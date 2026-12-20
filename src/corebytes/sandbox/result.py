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

import re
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

# The second trusted line shape: a non-evidence hint from an annotate-only
# monitor plugin, appended by the sandbox after sanitization. Like the kill
# marker it must not be forgeable, so a sample-printed "[sandbox] note:" line is
# stripped before the sandbox adds the real ones. The verdict layer never reads
# this shape (only KILL_MARKER), so a note never moves a verdict (invariant 5).
NOTE_MARKER = "[sandbox] note:"


def inconclusive_marker(reason: str = "") -> str:
    """
    Build the trusted "inconclusive" kill-marker line.

    A run the sandbox could not observe to completion - the box never
    started, the tracer was lost, or the sample outran the policy
    timeout - must never read as clean: an un-observed run has seen no
    behaviour, so it cannot clear a file (invariant 8, fail closed). The
    verdict layer (:func:`corebytes.cli.verdict.sandbox_inconclusive`)
    recognises this exact phrase and refuses to clear the file instead
    of letting a pre-detonation "clean" overview stand. The sandbox
    writes the line itself, after stripping any sample-forged marker, so
    the line is trusted exactly like a real stop marker; only a backend
    (never a sample) ever calls this.

    Args:
        reason (str): A short human reason, shown in logs only. The
            phrase "verdict is inconclusive" is always present so the
            verdict layer recognises the line whatever the reason says;
            only the first line of ``reason`` is kept so the marker is
            always a single, unforgeable line.

    Returns:
        str: One trusted ``KILL_MARKER`` line.

    """
    first = reason.splitlines()[0].strip() if reason else ""
    suffix = f" ({first})" if first else ""
    return f"{KILL_MARKER} verdict is inconclusive{suffix}"


# Control characters a sample must never be able to send to the analyst's
# terminal. ESC (0x1b) begins ANSI escape sequences that can move the cursor,
# clear the screen, rewrite an earlier line (forging a verdict) or exploit a
# terminal bug; carriage return can erase a line the same way; the remaining
# C0/C1 controls are non-printing noise. Tab and newline are the only controls
# kept.
_CONTROL_CODES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def strip_control_codes(output: str) -> str:
    """
    Remove terminal control characters from sample-controlled output.

    A sample fully controls its own stdout. Printed verbatim to the analyst's
    terminal, an ANSI escape (ESC, ``0x1b``) could move the cursor, clear the
    screen, rewrite an earlier line to forge a verdict, or exploit a terminal
    bug. This strips ESC and the other C0/C1 control characters and normalises
    carriage returns to newlines, keeping only tab and newline, so the sample's
    text is still shown but can never drive the terminal (§2.3: a sample's
    output is shown, never trusted).

    Args:
        output (str): The sample-controlled output.

    Returns:
        str: The output with terminal control characters removed.

    """
    normalised = output.replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL_CODES.sub("", normalised)


def strip_kill_markers(output: str) -> str:
    """
    Remove every runtime-marker line from sample-controlled output.

    The sandbox appends the real kill reason (``[sandbox] signal:``) and any
    monitor hints (``[sandbox] note:``) to the captured output, and the verdict
    layer plus the background metadata derive their findings from exactly those
    line shapes. A sample that prints its own ``[sandbox] signal: ... did nothing
    wrong`` (or a forged ``[sandbox] note:``) line would otherwise impersonate the
    trusted runtime and overwrite the true reasons with claims the sample invented
    (both boxes append the real markers AFTER the captured output, so only the
    sandbox's own lines survive this).

    Args:
        output (str): The captured output, before the real markers are
            appended.

    Returns:
        str: The output with every runtime-marker line stripped; unchanged
            text (byte for byte) when no marker line is present.

    """
    markers = (KILL_MARKER, NOTE_MARKER)
    if not any(line.lstrip().startswith(markers) for line in output.splitlines()):
        # Fast path: the common case (no impersonation attempt) must
        # not reflow the sample's bytes - splitlines/join would drop
        # the trailing newline and \r\n spellings.
        return output
    kept = [
        line for line in output.splitlines() if not line.lstrip().startswith(markers)
    ]
    return "\n".join(kept)
