"""The daemon run loop: watch, triage, notify.

Ties the pieces together: load the config, build the shared ``Engine`` and
``AnalysisCache`` once, then poll the watched folders and triage each new file,
surfacing the result to the user. The loop is resilient - one unreadable or
malformed file is logged and skipped, never fatal - and shuts down cleanly on
SIGTERM/SIGINT so a systemd user unit can stop it.

Nothing here runs privileged, detonates, or reaches the network (CLAUDE.md
invariants 2, 10): the daemon is a user-level triage-and-notify service.
"""

import logging
import signal
import threading
from types import FrameType

from corebytes.core.analysis_cache import AnalysisCache
from corebytes.core.engine import Engine
from corebytes.daemon.config import DaemonConfig, load_config
from corebytes.daemon.notify import notify
from corebytes.daemon.seen import SeenStore
from corebytes.daemon.triage import Triage, TriageResult, triage_file
from corebytes.daemon.watcher import FolderWatcher

_log = logging.getLogger("corebytes.daemon")

# Per-outcome notification wording. A clean result is phrased as "no red flags",
# never "safe": static triage is a hint, not proof (the product promise is
# near-100 % containment, never 100 %), so the human is always pointed back at
# the sandbox before trusting a file.
_ANNOUNCE: dict[Triage, tuple[str, str]] = {
    Triage.FLAGGED: (
        "CoreBytes: suspicious download",
        "{name} - static triage flagged it. Do not run it; open CoreBytes to "
        "analyse it.",
    ),
    Triage.CLEAN: (
        "CoreBytes: download triaged",
        "{name} - no static red flags. This is not a guarantee: detonate it in "
        "CoreBytes' sandbox before trusting it.",
    ),
    Triage.NEEDS_ATTENTION: (
        "CoreBytes: download needs attention",
        "{name} could not be triaged automatically; analyse it manually in "
        "CoreBytes.",
    ),
    Triage.SKIPPED_LARGE: (
        "CoreBytes: large download",
        "{name} is large and was not auto-triaged; analyse it in CoreBytes.",
    ),
}


def _configure_logging() -> None:
    """Set up daemon logging to stderr if the root logger is unconfigured.

    Returns:
        None
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s corebytes.daemon %(levelname)s %(message)s",
    )


def _announce(result: TriageResult) -> None:
    """Surface a triage result as a desktop notification.

    Args:
        result (TriageResult): The outcome to announce (an
            :attr:`Triage.ALREADY_ANALYSED` result is never passed here).

    Returns:
        None
    """
    title, template = _ANNOUNCE.get(result.status, _ANNOUNCE[Triage.NEEDS_ATTENTION])
    notify(title, template.format(name=result.path.name))


def _process(
    path,
    engine: Engine,
    cache: AnalysisCache,
    seen: SeenStore,
    config: DaemonConfig,
) -> bool:
    """Triage one changed file and notify, remembering it. Never raises.

    Summary:
        Runs :func:`triage_file`, skips a file already analysed or already seen,
        and otherwise records the digest and announces the result. A file that
        vanished or is unreadable is skipped silently; any other error is logged
        and announced as "needs attention" so the service keeps running
        (fail soft).

    Args:
        path: The changed file to triage.
        engine (Engine): The shared analysis engine.
        cache (AnalysisCache): The shared cache (read only here).
        seen (SeenStore): The daemon's already-triaged set.
        config (DaemonConfig): The run settings.

    Returns:
        bool: True if a notification was emitted for this file.
    """
    try:
        result = triage_file(path, engine, cache, config.max_triage_bytes)
    except OSError:
        # Removed/unreadable between the poll and this read; try again if it
        # reappears.
        _log.debug("skipping %s: unreadable", path)
        return False
    except Exception:  # defensive: one bad file must not kill the service
        _log.exception("unexpected triage failure for %s", path)
        notify(
            "CoreBytes: download needs attention",
            f"{path.name} could not be triaged automatically; analyse it "
            "manually in CoreBytes.",
        )
        return True

    if result.status is Triage.ALREADY_ANALYSED:
        return False
    if seen.contains(result.digest):
        return False

    seen.add(result.digest)
    _announce(result)
    _log.info("triaged %s: %s", path.name, result.status.value)
    return True


def _poll_once(
    watcher: FolderWatcher,
    engine: Engine,
    cache: AnalysisCache,
    seen: SeenStore,
    config: DaemonConfig,
) -> int:
    """Run one poll-and-triage pass over the watched folders.

    Args:
        watcher (FolderWatcher): The folder watcher.
        engine (Engine): The shared analysis engine.
        cache (AnalysisCache): The shared cache.
        seen (SeenStore): The daemon's already-triaged set.
        config (DaemonConfig): The run settings.

    Returns:
        int: How many files were announced this pass.
    """
    return sum(
        1 for path in watcher.poll() if _process(path, engine, cache, seen, config)
    )


def run(argv: list[str]) -> int:
    """Run the daemon until it is signalled to stop.

    Summary:
        Builds the shared services, baselines the watched folders (so only files
        that appear after start are triaged), then polls on the configured
        interval. SIGTERM/SIGINT request a clean shutdown.

    Args:
        argv (list[str]): Arguments after the ``daemon`` keyword (unused in this
            increment; accepted for a stable entry-point signature).

    Returns:
        int: 0 on a clean shutdown.
    """
    _configure_logging()
    config = load_config()
    engine = Engine()
    cache = AnalysisCache()
    seen = SeenStore(config.seen_path)
    watcher = FolderWatcher(config.watch_folders, config.skip_suffixes)

    stop = threading.Event()

    def _handle_signal(signum: int, _frame: FrameType | None) -> None:
        _log.info("received signal %s; shutting down", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    _log.info(
        "CoreBytes daemon started; watching %s (poll %.1fs)",
        ", ".join(str(folder) for folder in config.watch_folders),
        config.poll_interval,
    )
    # Baseline the folders without triaging their existing contents: the daemon
    # is a watcher for *new* downloads, not a bulk scanner.
    watcher.poll()

    while not stop.is_set():
        _poll_once(watcher, engine, cache, seen, config)
        stop.wait(config.poll_interval)

    _log.info("CoreBytes daemon stopped")
    return 0
