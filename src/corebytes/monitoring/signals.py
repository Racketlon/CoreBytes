"""The signature-based monitor backed by per-platform syscall trace tables."""

import re

from corebytes.config import configs
from corebytes.monitoring.base import Monitor, MonitorFinding


def syscall_signals_for_platform(platform: str) -> list[tuple[str, str]]:
    """
    Load the syscall trace table of one platform from the config module.

    The naming convention is `<OS>_SANDBOX_SYSCALLS` in configs.py
    (LINUX_SANDBOX_SYSCALLS, WINDOWS_SANDBOX_SYSCALLS, ...). Resolving
    the table by convention instead of importing a constant per platform
    is what keeps shared code OS-free: a contributed OS folder works as
    soon as its table exists in configs.py, and a missing table fails
    with a clear message instead of an ImportError.

    The table is list-tested but returned as a copy, so a detector
    cannot re-order the runtime configuration of later detectors by
    mutating the config list.

    Args:
        platform (str): Lowercase platform name as the registry uses it
            ("linux", "windows", ...).

    Returns:
        list[tuple[str, str]]: (regex, reason) pairs of the platform.

    Raises:
        KeyError: If configs.py has no `<OS>_SANDBOX_SYSCALLS` for this
            platform.
    """
    return _table_for_platform(platform, "SYSCALLS")


def _table_for_platform(platform: str, suffix: str) -> list[tuple[str, str]]:
    """
    Resolve `<OS>_SANDBOX_<suffix>` from configs.py by naming convention.

    Args:
        platform (str): Lowercase platform name ("linux", "windows", ...).
        suffix (str): Table name inside the constant, e.g. "SYSCALLS".

    Returns:
        list[tuple[str, str]]: A copy of the (regex, reason) table.

    Raises:
        KeyError: If configs.py has no matching constant.
    """
    attribute = f"{platform.upper()}_SANDBOX_{suffix}"
    try:
        table = getattr(configs, attribute)
    except AttributeError as error:
        raise KeyError(
            f"{attribute} not found in configs.py: platform '{platform}' "
            "needs its syscall trace table before its detectors can run"
        ) from error
    return list(table)


class SignalMonitor(Monitor):
    """
    Regex detector over one trace table.

    A trace table pairs a syscall-line regex with a plain-language
    reason: the rows see what the sample *executed* on its recorded
    event stream (strace lines on Linux), never what it printed. Which
    table a monitor instance scans is decided by whoever builds it - on
    this platform via syscall_signals_for_platform inside the platform
    folder's detectors() - so the class itself stays OS-free.

    The individual patterns are compiled once at construction into
    case-insensitive compiled patterns checked in table order: many
    small scans per chunk were measurably slower in the first version
    of the monitor loop, and the order defines which reason wins when
    two patterns match the same line. Trace rows carry their own
    line-start anchors (TRACE_LINE_HEAD in configs.py), so quoted
    buffer or argv text cannot fake a match.
    """

    def __init__(self, signals: list[tuple[str, str]]) -> None:
        """
        Compile the trace table this monitor instance scans.

        Args:
            signals (list[tuple[str, str]]): (regex, reason) pairs,
                usually syscall_signals_for_platform(<this platform>).
        """
        self._compiled: list[tuple[re.Pattern[str], str]] = [
            (re.compile(pattern, re.IGNORECASE), reason) for pattern, reason in signals
        ]

    def scan(self, tail: str) -> MonitorFinding | None:
        """
        Scan the trace tail against every signal pattern in order.

        Args:
            tail (str): The recent recorded event stream of the sample
                (strace syscall lines), decoded text.

        Returns:
            MonitorFinding | None: Finding with the user-facing reason,
                and the matched trace text for debugging.
        """
        for pattern, reason in self._compiled:
            match = pattern.search(tail)
            if match is None:
                continue
            matched_text = match.group(0)
            return MonitorFinding(reason=reason, matched=matched_text)
        return None
