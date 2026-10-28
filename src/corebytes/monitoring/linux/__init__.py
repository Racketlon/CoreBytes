"""Linux-specific detectors of the runtime monitoring package.

Platform folder contract:

- the folder must expose ``detectors() -> list[Monitor]``;
- detector classes that are platform-neutral belong in the shared files
  next to ``signals.py``; only Linux-only output sources (journald tails,
  ptrace observers, ...) go here;
- a detector reports ``MonitorFinding`` in plain user language; it never
  kills anything - the kill decision stays with the Linux sandbox loop.
"""

from corebytes.config import configs
from corebytes.monitoring.base import Monitor
from corebytes.monitoring.honeypot import HoneypotMonitor
from corebytes.monitoring.signals import (
    SignalMonitor,
    syscall_signals_for_platform,
)


def detectors() -> list[Monitor]:
    """
    Register every Linux-specific runtime detector.

    The syscall trace reads what the sample executes, so it cannot be
    talked around: a printed claim is easy to fake, and a normal
    program's crash messages contain the same words
    ("getaddrinfo", "operation not permitted") a sample could rhyme
    with — printed output was its own signal table before, and the
    entry was removed for exactly those reasons. Without the trace
    wrapper (app/browser policies) the only behavioural evidence is
    the honeypot, which is inert in those policies; the monitor chain
    then degrades to the limits layer (memory, pids, wall clock).

    Returns:
        list[Monitor]: syscall trace table + honeypot decoys.
    """
    return [
        SignalMonitor(syscall_signals_for_platform("linux")),
        HoneypotMonitor(configs.SANDBOX_HONEYPOT_FILES),
    ]
