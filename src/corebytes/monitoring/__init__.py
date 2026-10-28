"""
Runtime monitor module

CoreBytes' extensible detector package. While a detonation runs, the
sandbox streams the sample's recorded trace (strace syscall lines on
Linux) through a MonitorHandler; every monitor scans the trace tail
and, on a hit, reports a MonitorFinding whose reason string is what
the verdict layer shows the user. The sample's visible output is
presentation only and never judged: printed content is fully
sample-controlled text.

Layout and extension points:

- shared (platform-free): base.py (Monitor contract + MonitorFinding),
  handler.py (detector aggregation), signals.py (the generic
  SignalMonitor + the syscall_signals_for_platform resolver for
  `<OS>_SANDBOX_SYSCALLS` tables), registry.py (platform discovery);
- per platform: one folder per OS (linux/, windows/, ...), each exposing
  detectors() -> list[Monitor]. Creating a folder is the entire OS
  integration: available_platforms() and handler_for_platform() pick it
  up automatically, so an open-source contributor adds macOS, Android,
  FreeBSD or anything else without touching shared code.

Design rules that keep this usable on every platform:

1. Detecting lives here, killing lives in the sandbox platform module.
   A monitor never owns a process group; it only reports findings. This
   is what lets the same monitoring package drive a Linux sandbox today
   and a Windows runner later, where process termination becomes job
   object semantics instead of os.killpg.
2. Monitors are platform-neutral by contract: scan() receives plain text
   of a recorded event stream. OS-specific sources (strace today, ETW
   tails, snort alerts later) live in concrete monitor classes inside
   the platform folder.
3. The trace tables follow the convention `<OS>_SANDBOX_SYSCALLS` in
   configs.py (LINUX_SANDBOX_SYSCALLS with rows, WINDOWS a ready
   placeholder); a platform folder resolves its table with
   signals.syscall_signals_for_platform, so signals code never branches
   on the running OS - ownership stays with the folder.
"""

from corebytes.monitoring.base import Monitor, MonitorFinding
from corebytes.monitoring.handler import MonitorHandler
from corebytes.monitoring.registry import (
    available_platforms,
    detectors_for_platform,
    handler_for_platform,
)
from corebytes.monitoring.signals import SignalMonitor

__all__ = [
    "Monitor",
    "MonitorHandler",
    "MonitorFinding",
    "SignalMonitor",
    "available_platforms",
    "detectors_for_platform",
    "handler_for_platform",
]
