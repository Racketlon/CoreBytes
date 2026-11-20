"""
Windows-specific detectors of the runtime monitoring package.

Platform folder contract (discovered by monitoring.registry):

- the folder must expose ``detectors() -> list[Monitor]``;
- detector classes that are platform-neutral belong in the shared files
  next to ``signals.py`` (e.g. the decoy machinery in
  monitoring/honeypot.py); only Windows-only capture sources (Sysmon,
  event logs, ETW) live here;
- a detector reports ``MonitorFinding`` in plain user language; it never
  kills anything - the kill decision stays with the Windows runner
  (box termination via Start.exe instead of process groups).

Contributors can add a new OS the same way: create the folder, expose
``detectors()``, done - registry and handler pick it up without a change
in shared code.
"""

from corebytes.config import configs
from corebytes.config.configs import WINDOWS_TRACE_FILE_HEAD
from corebytes.monitoring.base import Monitor
from corebytes.monitoring.honeypot import HoneypotMonitor
from corebytes.monitoring.signals import SignalMonitor, syscall_signals_for_platform


def detectors(intent: str = "detonate") -> list[Monitor]:
    """
    Build the Windows runtime detector chain for one policy intent.

    The chain mirrors the Linux one deliberately: a signal-state machine
    row per (purpose, reason) pair of the WINDOWS_SANDBOX_SYSCALLS table
    filtered by intent, plus the decoy detector over the same canary
    list as the Linux folder - same class, Windows trace head - so a
    finding has the same meaning and the same words on both platforms.
    Which stream counts as a file statement is owned here: the Sysmon
    file-event family (file_create, file_delete, ...) writes its own
    line shape, so the decoy patterns anchor on WINDOWS_TRACE_FILE_HEAD
    instead of the Linux strace head.

    Args:
        intent (str): The policy intent ("detonate", "app", "browser");
            intent-scoped rows (the connect rule) filter accordingly.

    Returns:
        list[Monitor]: The monitors in chain order (signals first, then
            the honeypot, matching the Linux folder).

    """
    return [
        SignalMonitor(syscall_signals_for_platform("windows", intent)),
        HoneypotMonitor(
            list(configs.SANDBOX_HONEYPOT_FILES),
            trace_head=WINDOWS_TRACE_FILE_HEAD,
        ),
    ]
