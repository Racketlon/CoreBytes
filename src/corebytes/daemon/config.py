"""Daemon configuration: what to watch and how often.

The daemon's tunables live in ``config/configs.py`` (CLAUDE.md invariant 7:
user-tunable values go there, not in ``constants.py``). This module turns them
into a validated, immutable :class:`DaemonConfig`, clamping anything unsafe - a
sub-second poll that would busy-spin the CPU, a watch path given as ``~`` - so
the service always starts from known-good settings.
"""

from dataclasses import dataclass
from pathlib import Path

from corebytes.config import configs

# A background service must never busy-spin, so the poll interval is clamped to
# this floor however low the config is set.
_MIN_POLL_SECONDS = 1.0


@dataclass(frozen=True)
class DaemonConfig:
    """Resolved, validated settings for one daemon run.

    Attributes:
        watch_folders (tuple[Path, ...]): Folders polled for new files.
        poll_interval (float): Seconds between polls (>= ``_MIN_POLL_SECONDS``).
        skip_suffixes (tuple[str, ...]): Lowercase filename suffixes to ignore
            (in-progress downloads).
        max_triage_bytes (int): Largest file triaged inline; larger files are
            noted for a user-driven analysis.
        seen_path (Path): Where the daemon records already-triaged digests.
    """

    watch_folders: tuple[Path, ...]
    poll_interval: float
    skip_suffixes: tuple[str, ...]
    max_triage_bytes: int
    seen_path: Path


def load_config() -> DaemonConfig:
    """Build a :class:`DaemonConfig` from ``configs.py``, clamped to safe values.

    Summary:
        Reads the ``DAEMON_*`` settings, expands ``~`` in every path, lowercases
        the skip suffixes and raises a too-low poll interval to the floor.

    Returns:
        DaemonConfig: The validated settings for this run.
    """
    poll = max(float(configs.DAEMON_POLL_INTERVAL_SECONDS), _MIN_POLL_SECONDS)
    folders = tuple(Path(p).expanduser() for p in configs.DAEMON_WATCH_FOLDERS)
    suffixes = tuple(s.lower() for s in configs.DAEMON_SKIP_SUFFIXES)
    return DaemonConfig(
        watch_folders=folders,
        poll_interval=poll,
        skip_suffixes=suffixes,
        max_triage_bytes=int(configs.DAEMON_MAX_TRIAGE_BYTES),
        seen_path=Path(configs.DAEMON_SEEN_PATH).expanduser(),
    )
