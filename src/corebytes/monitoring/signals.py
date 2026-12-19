"""
The signature-based monitor backed by per-platform syscall trace tables.
"""

import re

from corebytes.config import configs
from corebytes.monitoring.base import Monitor, MonitorFinding


def syscall_signals_for_platform(
    platform: str, intent: str = "detonate"
) -> list[tuple[str, str]]:
    """
    Load the syscall trace table of one platform from the config module.

    The naming convention is `<OS>_SANDBOX_SYSCALLS` in configs.py
    (LINUX_SANDBOX_SYSCALLS, WINDOWS_SANDBOX_SYSCALLS, ...). Resolving
    the table by convention instead of importing a constant per platform
    is what keeps shared code OS-free: a contributed OS folder works as
    soon as its table exists in configs.py, and a missing table fails
    with a clear message instead of an ImportError.

    Table rows may restrict themselves to intents: a third column
    (a tuple of intent names) drops the row for every policy whose
    intent is not listed. Rows without the third column apply always.
    This is what makes the signal table policy-aware: the detonate rows
    watch a malware sample's whole anatomy, while an app/browser policy
    answers "may it connect" itself through its network field.

    The table is list-tested but returned as a filtered copy, so a
    detector cannot re-order the runtime configuration of later
    detectors by mutating the config list.

    Args:
        platform (str): Lowercase platform name as the registry uses it
            ("linux", "windows", ...).
        intent (str): The policy intent ("detonate", "app", "browser")
            the table rows are filtered for.

    Returns:
        list[tuple[str, str]]: (regex, reason) pairs of the platform for
        this intent.

    Raises:
        KeyError: If configs.py has no `<OS>_SANDBOX_SYSCALLS` for this
            platform.

    """
    return _table_for_platform(platform, "SYSCALLS", intent)


def ebpf_signals_for_platform(
    platform: str, intent: str = "detonate"
) -> list[tuple[str, str]]:
    """
    Load the eBPF exec signal table of one platform from the config module.

    Same convention and machinery as :func:`syscall_signals_for_platform`, but
    for the kernel tracer's ``CB_EXEC`` event stream: the table is
    ``<OS>_SANDBOX_EBPF`` in configs.py (e.g. ``LINUX_SANDBOX_EBPF``). Resolving
    by convention keeps shared code OS-free: a platform gains an eBPF detector as
    soon as its table exists, and a missing table fails with a clear message.

    Args:
        platform (str): Lowercase platform name ("linux", ...).
        intent (str): The policy intent the rows are filtered for.

    Returns:
        list[tuple[str, str]]: (regex, reason) pairs of the platform for this
        intent.

    Raises:
        KeyError: If configs.py has no `<OS>_SANDBOX_EBPF` for this platform.

    """
    return _table_for_platform(platform, "EBPF", intent)


def _table_for_platform(
    platform: str, suffix: str, intent: str
) -> list[tuple[str, str]]:
    """
    Resolve `<OS>_SANDBOX_<suffix>` from configs.py by naming convention.

    Args:
        platform (str): Lowercase platform name ("linux", "windows", ...).
        suffix (str): Table name inside the constant, e.g. "SYSCALLS".
        intent (str): The policy intent the rows are filtered for.

    Returns:
        list[tuple[str, str]]: A copy of the (regex, reason) rows that
        apply to this intent.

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
    rows: list[tuple[str, str]] = []
    for row in table:
        # A scoped row names its intents; a row tagged "always" (or an
        # untagged row) applies to every intent.
        if len(row) > 2 and "always" not in row[2] and intent not in row[2]:
            continue
        rows.append((row[0], row[1]))
    # The built-in signal table is the only source of SignalMonitor rows. A user
    # who wants to add their own runtime detection writes a Python Monitor plugin
    # under ~/.corebytes/monitors/<Name>/ (see monitoring.plugins); the registry
    # loads it as its own monitor, so the built-in table stays a fixed, trusted
    # baseline that user code never edits.
    return rows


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
