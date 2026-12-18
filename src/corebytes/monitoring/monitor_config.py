"""Extensible, user-defined runtime monitorings from ``~/.corebytes/monitor/``.

Phase 4. A user can drop declarative monitor definitions into the monitor folder
to extend what the runtime signal monitor flags, and toggle each one on or off.
These are **data, never code** (CLAUDE.md §9): a monitor is a TOML file naming a
regex over the sample's recorded syscall/event stream plus the plain-language
reason to show - exactly the shape of a built-in row in
``configs.<OS>_SANDBOX_SYSCALLS``. CoreBytes never imports or executes anything
from this folder.

Safety properties:

* **Additive only.** Custom rows are *appended* to the built-in signal table.
  They can make the monitor flag *more*, never less: a custom rule can never
  suppress a built-in finding or make a malicious sample look clean. Disabling a
  custom rule only removes that user's own added signal.
* **The user's own trusted config, not a sample.** These files come from the user
  (like a policy or a profile), read at analysis start, never from an analysed
  file. A row still only matches the *recorded* event stream (a trusted tracer
  marker), so like every built-in row it watches what the sample executed, not
  what it printed (invariant 3).
* **Validated and bounded.** Every field is checked: a safe name, a known
  platform and intents, a bounded reason, and a regex that actually compiles.
  An invalid or unparseable file is skipped (fail closed, invariant 8) and never
  breaks analysis; :func:`load_errors` surfaces why for the CLI/GUI.
* **Never a confinement knob.** A custom monitor adds an *observation*. It cannot
  change the sandbox policy, the seccomp set or any limit; those are not
  expressible here.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from corebytes.config.constants import MONITOR_DIR

# The intents a row may scope itself to, matching the third column of a built-in
# row in configs.<OS>_SANDBOX_SYSCALLS. "always" means every intent.
_VALID_INTENTS = frozenset({"always", "detonate", "app", "browser"})
# The platforms a custom monitor may target (mirrors the monitoring registry).
_VALID_PLATFORMS = frozenset({"linux", "windows"})
# Bounds on the free-text fields, so a crafted file cannot blow up memory or
# produce an unreadable report line.
_NAME_MAX_LEN = 64
_REASON_MAX_LEN = 200
_PATTERN_MAX_LEN = 2000
# Only these keys are allowed in a monitor file; a stray key is an error (the
# file is the user's own config, so a typo should be surfaced, not ignored).
_ALLOWED_KEYS = frozenset(
    {"name", "platform", "intents", "pattern", "reason", "enabled"}
)


class MonitorConfigError(Exception):
    """A custom monitor file is invalid (bad field, bad regex, unknown key)."""


@dataclass(frozen=True)
class CustomMonitor:
    """One user-defined runtime monitoring, loaded from a TOML file.

    Attributes:
        name (str): A safe, unique-ish id (also the report label source).
        platform (str): ``"linux"`` or ``"windows"`` - which event stream it
            scans.
        intents (tuple[str, ...]): The policy intents it applies to, or
            ``("always",)``.
        pattern (str): The regex over the recorded event stream (validated to
            compile).
        reason (str): The plain-language finding shown when it matches.
        enabled (bool): Whether the monitoring is active.
        source (Path): The file it was loaded from (for diagnostics).
    """

    name: str
    platform: str
    intents: tuple[str, ...]
    pattern: str
    reason: str
    enabled: bool
    source: Path

    def applies_to(self, platform: str, intent: str) -> bool:
        """Whether this monitor runs for a given platform and intent.

        Args:
            platform (str): The platform being analysed.
            intent (str): The policy intent of the run.

        Returns:
            bool: True if enabled, on this platform, and scoped to this intent
            (or to ``always``).
        """
        if not self.enabled or self.platform != platform:
            return False
        return "always" in self.intents or intent in self.intents


def _validate(data: dict[str, Any], source: Path) -> CustomMonitor:
    """Validate one parsed monitor mapping into a :class:`CustomMonitor`.

    Args:
        data (dict[str, Any]): The parsed TOML table.
        source (Path): The file it came from (for the dataclass + errors).

    Returns:
        CustomMonitor: The validated monitor.

    Raises:
        MonitorConfigError: Any field is missing, the wrong type, out of bounds,
            names an unknown platform/intent, carries a stray key, or the regex
            does not compile.
    """
    stray = set(data) - _ALLOWED_KEYS
    if stray:
        raise MonitorConfigError(f"unknown key(s): {', '.join(sorted(stray))}")

    name = data.get("name")
    if not isinstance(name, str) or not name:
        raise MonitorConfigError("'name' must be a non-empty string")
    if len(name) > _NAME_MAX_LEN or not all(
        c.islower() and c.isascii() or c.isdigit() or c in "-_" for c in name
    ):
        raise MonitorConfigError(
            "'name' must be lowercase ascii letters, digits, '-' or '_'"
        )

    platform = data.get("platform")
    if platform not in _VALID_PLATFORMS:
        raise MonitorConfigError(
            f"'platform' must be one of {sorted(_VALID_PLATFORMS)}"
        )

    intents_raw = data.get("intents", ["detonate"])
    if not isinstance(intents_raw, list) or not intents_raw:
        raise MonitorConfigError("'intents' must be a non-empty list")
    intents = tuple(intents_raw)
    if not all(isinstance(i, str) and i in _VALID_INTENTS for i in intents):
        raise MonitorConfigError(f"each intent must be one of {sorted(_VALID_INTENTS)}")

    reason = data.get("reason")
    if not isinstance(reason, str) or not reason:
        raise MonitorConfigError("'reason' must be a non-empty string")
    if len(reason) > _REASON_MAX_LEN:
        raise MonitorConfigError(f"'reason' exceeds {_REASON_MAX_LEN} characters")

    pattern = data.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        raise MonitorConfigError("'pattern' must be a non-empty string")
    if len(pattern) > _PATTERN_MAX_LEN:
        raise MonitorConfigError(f"'pattern' exceeds {_PATTERN_MAX_LEN} characters")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise MonitorConfigError(f"'pattern' is not a valid regex: {exc}") from exc

    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        raise MonitorConfigError("'enabled' must be true or false")

    return CustomMonitor(
        name=name,
        platform=platform,
        intents=intents,
        pattern=pattern,
        reason=reason,
        enabled=enabled,
        source=source,
    )


def _iter_files(monitor_dir: Path) -> list[Path]:
    """List the monitor definition files in the folder, sorted for determinism.

    Args:
        monitor_dir (Path): The monitor configuration folder.

    Returns:
        list[Path]: The ``*.toml`` files, sorted by name. Empty if the folder is
        absent or unreadable (fail closed - no custom monitors, never an error).
    """
    try:
        return sorted(p for p in monitor_dir.glob("*.toml") if p.is_file())
    except OSError:
        return []


def load_custom_monitors(monitor_dir: Path | None = None) -> list[CustomMonitor]:
    """Load and validate every custom monitor, skipping invalid files.

    Args:
        monitor_dir (Path | None): The folder to read; defaults to the current
            ``MONITOR_DIR`` (resolved at call time so it stays test-overridable).

    Returns:
        list[CustomMonitor]: The valid monitors (enabled and disabled both; the
        caller filters). An invalid file is skipped - see :func:`load_errors`.
    """
    monitor_dir = MONITOR_DIR if monitor_dir is None else monitor_dir
    monitors: list[CustomMonitor] = []
    seen: set[str] = set()
    for path in _iter_files(monitor_dir):
        try:
            with open(path, "rb") as handle:
                data = tomllib.load(handle)
            monitor = _validate(data, path)
        except (OSError, tomllib.TOMLDecodeError, MonitorConfigError):
            # Fail closed on this file: skip it, keep analysing. The reason is
            # available through load_errors for the CLI/GUI to show.
            continue
        if monitor.name in seen:
            continue  # first file with a name wins; a duplicate is ignored
        seen.add(monitor.name)
        monitors.append(monitor)
    return monitors


def load_errors(monitor_dir: Path | None = None) -> list[tuple[Path, str]]:
    """Report which monitor files failed to load and why (for the CLI/GUI).

    Args:
        monitor_dir (Path | None): The folder to read; defaults to the current
            ``MONITOR_DIR`` (resolved at call time).

    Returns:
        list[tuple[Path, str]]: ``(file, message)`` for each invalid file, so
        the user can fix their own config. Loading never fails analysis; this is
        purely diagnostic.
    """
    monitor_dir = MONITOR_DIR if monitor_dir is None else monitor_dir
    errors: list[tuple[Path, str]] = []
    for path in _iter_files(monitor_dir):
        try:
            with open(path, "rb") as handle:
                data = tomllib.load(handle)
            _validate(data, path)
        except (OSError, tomllib.TOMLDecodeError, MonitorConfigError) as exc:
            errors.append((path, str(exc)))
    return errors


def custom_signal_rows(
    platform: str, intent: str, monitor_dir: Path | None = None
) -> list[tuple[str, str]]:
    """Return the enabled custom ``(regex, reason)`` rows for a platform/intent.

    These are appended to the built-in signal table by
    ``monitoring.signals.syscall_signals_for_platform``.

    Args:
        platform (str): The platform being analysed ("linux"/"windows").
        intent (str): The policy intent of the run.
        monitor_dir (Path): The folder to read.

    Returns:
        list[tuple[str, str]]: ``(pattern, reason)`` rows, in file-name order.
    """
    return [
        (m.pattern, m.reason)
        for m in load_custom_monitors(monitor_dir)
        if m.applies_to(platform, intent)
    ]
