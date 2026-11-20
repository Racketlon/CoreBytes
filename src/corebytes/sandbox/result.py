"""
Shared Sandbox Result Module.

The execution outcome classes every platform sandbox returns. They live
in a shared module instead of the Linux one so a Windows (or any other
platform) sandbox can report the same shape without importing the Linux
package - a platform import must stay Linux-free on a Windows host and
Windows-free on a Linux host, while the result contract is identical on
both.

The contract is deliberately identical to what the Linux box has been
returning since the first usable sandbox: callers (background runner,
verdict layer, CLI summary) parse this shape, and a new platform never
renegotiates it.
"""

from dataclasses import dataclass


@dataclass
class SandboxResult:
    """
    Outcome of one sandboxed execution.

    Attributes:
        exit_code: The exit code, or None if the process did not report one.
        timed_out: True when the wall-clock timeout killed the program.
        stopped: True when the output monitor killed the program because it
            showed malicious behaviour before it could run to completion.
        duration_seconds: Wall-clock runtime of the execution.
        backend (str): The backend that ran the program ("bwrap", "sandboxie").
        limits: The resource mechanism used ("cgroup2", "rlimits", "none").
            A platform without its own resource mechanism reports "none".
        seccomp: The seccomp mode that was applied ("denylist", "off", ...).
            Platforms without syscall filtering report "off".
        output: stdout and stderr of the sample itself. Trace/event data
            is deliberately kept out of this stream (the desktop user
            should see program behaviour, not a trace flood); it lives
            in `trace` instead.
        trace (str): The last trace bytes the engine saw, for debugging.
            No matter the consumer, the whole flow of the trace waited
            here so tests and callers can judge it without printing.
            On Linux these are strace lines, on Windows normalized
            Sysmon event lines of the monitored process tree.
        honeypots_planted (int): Number of decoy files actually present for
            this run. -1 means the run had no trace and therefore no decoy
            detector; 0 with trace on means the detector was armed but had
            nothing to watch, and callers must warn instead of claiming a
            behaviour-free run.

    """

    exit_code: int | None
    timed_out: bool
    duration_seconds: float
    backend: str
    limits: str = "none"
    seccomp: str = "off"
    stopped: bool = False
    output: str = ""
    trace: str = ""
    honeypots_planted: int = -1
    # Process id of the launched sample (when the backend can report it),
    # so UIs can show a live PID in the shared instance registry.
    pid: int | None = None


class SandboxLaunchError(RuntimeError):
    """
    The sandbox backend failed to start; the target never ran.
    """


# The one trusted line shape in the captured output: the sandbox itself
# appends it when the monitor kills the run. A sample fully controls
# its own stdout, so anything matching this shape that arrives BEFORE
# the sandbox's own marker is an impersonation attempt.
KILL_MARKER = "[sandbox] signal:"


def strip_kill_markers(output: str) -> str:
    """
    Remove every kill-marker line from sample-controlled output.

    The sandbox appends the real kill reason to the captured output, and
    the verdict layer plus the background metadata derive their findings
    from exactly that line shape. A sample that prints its own
    "[sandbox] signal: ... did nothing wrong" line would otherwise
    impersonate the trusted runtime and overwrite the true reason with a
    claim the sample invented (both boxes append the real marker AFTER
    the captured output, so only the sandbox's own line survives this).

    Args:
        output (str): The captured output, before the real marker is
            appended.

    Returns:
        str: The output with every kill-marker line stripped; unchanged
            text (byte for byte) when no marker line is present.

    """
    if not any(line.lstrip().startswith(KILL_MARKER) for line in output.splitlines()):
        # Fast path: the common case (no impersonation attempt) must
        # not reflow the sample's bytes - splitlines/join would drop
        # the trailing newline and \r\n spellings.
        return output
    kept = [
        line
        for line in output.splitlines()
        if not line.lstrip().startswith(KILL_MARKER)
    ]
    return "\n".join(kept)
