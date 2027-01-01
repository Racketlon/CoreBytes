"""
Linux Sandbox Module

Checks if the sandbox folder exists for Linux, resolves the policy
for the given file and executes untrusted code in the sandbox.

The confinement is built from four independent layers, so each one can
be tested and explained on its own:

    Layer 1  namespaces + minimal filesystem view    (bubblewrap)
    Layer 2  capabilities dropped, no nested userns  (bubblewrap)
    Layer 3  syscall filtering                       (seccomp filter)
    Layer 4  resource caps                           (cgroup v2 / rlimits)

The engine turns a Policy into kernel features and runs the program,
then returns its exit code and captured output. It never raises for a
non-zero program exit; it only raises when the sandbox itself could not
start, so a caller never mistakes "sandbox broken" for "attack caught".
"""

import os
import select
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from corebytes.config.constants import (
    SANDBOX_LAUNCH_FAILURE_PATTERNS,
    SANDBOX_NO_START_SENTINEL,
    SANDBOX_SAMPLE_NOEXEC_CODES,
)

from corebytes.config.configs import SANDBOX_CONFIG_FOLDER, SANDBOX_TRACE_SYSCALLS
from corebytes.monitoring import MonitorHandler, handler_for_platform
from corebytes.sandbox.linux import backends, filesystem, limits, seccomp
from corebytes.sandbox.linux.policy import Policy, resolve_policy
from corebytes.sandbox.linux.spawn_env import BWRAP_SPAWN_CWD, bwrap_spawn_env
from corebytes.sandbox.result import (
    SandboxLaunchError,
    SandboxResult,
    inconclusive_marker,
    strip_control_codes,
    strip_kill_markers,
)

# Re-exported under the historic names: tests and the background runner
# import both classes from the Linux module; the shared definitions in
# platform-neutral sandbox.result keep the same names so no import site
# has to move.
__all__ = ["SandboxResult", "LinuxSandbox", "DbusProxy"]


class LinuxSandbox:
    """
    A sandbox for running Linux executables with bubblewrap.

    """

    def __init__(
        self,
        config_folder: Path = SANDBOX_CONFIG_FOLDER,
        monitor: MonitorHandler | None = None,
    ):
        """
        Initializes the LinuxSandbox with the specified configuration folder.

        Args:
            config_folder (Path): Folder for saved policies and profiles.
            monitor (MonitorHandler | None): The monitor handler resolved
                from the DetectOS platform by the sandbox handler. Tests
                may pass their own; None keeps this direct construction
                runnable with the platform's own handler.

        """
        self.config_folder = config_folder
        self.backend = "unset"
        self.last_output = ""
        # The full result of the last run, kept next to the exit code so
        # a caller can tell a monitor stop from a policy timeout without
        # re-deriving it from the bare code. None until a run completes.
        self.last_result: SandboxResult | None = None
        # Detection lives in the monitoring package, killing here: the
        # handler reports, the loop in _spawn decides. A caller-injected
        # monitor is respected as-is (tests, custom detector chains);
        # when the sandbox builds its own, run() rebuilds it per policy
        # intent, because the signal rows are policy-aware now.
        self._monitor_injected = monitor is not None
        self.monitor = monitor if monitor is not None else handler_for_platform("linux")

    def check_folder_exists(self) -> None:
        """
        Checks if the configuration folder exists, creating it if it does not.

        """
        if not self.config_folder.exists():
            self.config_folder.mkdir(parents=True)

    def run_sandbox(
        self,
        file_path: Path,
        argv: list[str] | None = None,
        policy: Policy | None = None,
        trace_consumer: Callable[[str], None] | None = None,
        pid_consumer: Callable[[int], None] | None = None,
    ) -> int:
        """
        Runs the sandbox for the specified file path, returning the exit code.

        Args:
            file_path (Path): The sample to execute.
            argv (list[str] | None): Arguments for the sample itself.
            trace_consumer (Callable[[str], None] | None): Called with every
                complete syscall trace line as it is observed, or None when
                the trace stays an internal evidence stream (--debug/--log
                wire their own consumer).
        Returns:
            int: The exit code of the sandboxed program, or -1 when the
                sandbox could not be started.

        """
        if not file_path.exists():
            raise FileNotFoundError(f"Executable {file_path} not found")

        print(
            f"Running sandbox for {Path(file_path).resolve()} {' '.join(argv or [])}".rstrip()
        )

        if policy is None:
            policy = resolve_policy(file_path, self.config_folder)

        try:
            result = self.run(
                file_path,
                argv,
                policy,
                trace_consumer=trace_consumer,
                pid_consumer=pid_consumer,
            )
        except (SandboxLaunchError, RuntimeError) as error:
            print(f"[sandbox] {error}")
            # A run that never started has observed no behaviour, so it must
            # not read as clean (invariant 8). Emit the trusted inconclusive
            # marker instead of an empty transcript: the verdict layer reads
            # it and refuses to clear the file, exactly like the other
            # inconclusive endings this backend already marks.
            self.last_output = inconclusive_marker(str(error))
            self.last_result = None
            return SANDBOX_NO_START_SENTINEL

        self.backend = result.backend
        # Strip terminal control codes before the sample's output is shown or
        # logged: a sample must not be able to drive the analyst's terminal
        # with ANSI escapes (finding #21). last_output feeds the transcript
        # log and the verdict helpers, so sanitising here covers both.
        clean_output = strip_control_codes(result.output or "")
        self.last_output = clean_output
        self.last_result = result
        if clean_output:
            print(clean_output, end="" if clean_output.endswith("\n") else "\n")
        print(
            f"[sandbox] backend={result.backend} limits={result.limits} "
            f"seccomp={result.seccomp} stopped={result.stopped} "
            f"timed_out={result.timed_out} duration={result.duration_seconds}s"
        )
        return (
            result.exit_code
            if result.exit_code is not None
            else SANDBOX_NO_START_SENTINEL
        )

    def run(
        self,
        file_path: Path,
        argv: list[str] | None = None,
        policy: Policy | None = None,
        trace_consumer: Callable[[str], None] | None = None,
        pid_consumer: Callable[[int], None] | None = None,
    ) -> SandboxResult:
        """
        Run a program under a policy and return the full result.

        This is the engine core. It prepares the seccomp filter and the
        D-Bus proxy, builds the backend command, adds the resource limits
        and spawns the program, then cleans everything up again.

        Args:
            file_path (Path): The program to run.
            argv (list[str] | None): Arguments for the program.
            policy (Policy | None): The policy to apply. When None, the
                per-file policy is resolved: a companion TOML named after
                the file stem if one exists, else the detonate default.
                The policy decides whether a trace pipeline exists at
                all (trace: strace); the consumer decides who receives
                the trace lines. Without a trace pipeline the consumer
                never fires.
            trace_consumer (Callable[[str], None] | None): Called with every
                complete syscall trace line as it is observed, or None when
                the trace stays an internal evidence stream.

        Returns:
            SandboxResult: The exit code, timing and captured output.

        Raises:
            FileNotFoundError: If the program does not exist.
            SandboxLaunchError: If the sandbox backend could not start.

        """
        if not file_path.exists():
            raise FileNotFoundError(f"Executable {file_path} not found")

        # The sandbox backend needs an absolute binary path: bwrap execvp's
        # the name as given, and a bare "calculator" or "./calculator" is
        # only valid relative to the caller's cwd, which never reaches the
        # execvp call. absolute means it exists inside the sandbox too,
        # because the sample folder is mounted at the same host path.
        file_path = Path(file_path).resolve()

        argv = list(argv or [])
        if policy is None:
            policy = resolve_policy(file_path, self.config_folder)
        policy = policy.expand()
        if not self._monitor_injected:
            # The signal rows are scoped by intent: a browser policy
            # that answers network itself must not inherit the
            # detonate table's connect rule (and vice versa). The
            # detector chain is rebuilt here, once per run, resolved
            # from the same policy that confines the run.
            self.monitor = handler_for_platform("linux", intent=policy.intent)
        backend = _resolve_backend()

        # Layer 3: compile the syscall filter and hold an open descriptor
        # for bubblewrap, which reads the BPF program from that fd.
        seccomp_file: str | None = None
        seccomp_fd = -1
        seccomp_mode = "off"
        if policy.seccomp != "off" and seccomp.seccomp_available():
            seccomp_file = seccomp.write_seccomp_program(
                policy.seccomp,
                # The strace wrapper unblocks only the tracer's own
                # reaches; the sample keeps the full tightness of the
                # filter, and its ptrace attempts still show up as
                # trace lines for the signal table.
                allow=SANDBOX_TRACE_SYSCALLS if policy.trace else (),
            )
            if seccomp_file:
                seccomp_fd = os.open(seccomp_file, os.O_RDONLY)
                seccomp_mode = policy.seccomp

        dbus_proxy = _start_dbus_proxy(policy) if policy.dbus else None
        # Trace mode hands strace its own pipe: the write end travels
        # into the sandbox, the read end stays here, and the two
        # evidence streams (sample output vs. syscall trace) are kept
        # apart for the rest of the run.
        trace_r_fd: int = -1
        trace_w_fd: int = -1
        if policy.trace:
            trace_r_fd, trace_w_fd = os.pipe()
        try:
            command = _build_command(
                policy,
                str(file_path),
                argv,
                seccomp_file,
                dbus_proxy.socket if dbus_proxy else None,
            )
            if seccomp_fd >= 0:
                command = [
                    str(seccomp_fd) if arg == "@SECCOMP_FD@" else arg for arg in command
                ]

            # The decoy detector is only meaningful when the decoys exist.
            # --ro-bind-try silently skips a missing file, so count what is
            # actually on disk and let the caller warn on zero (fail-open
            # silence here would turn "not observed" into "clean").
            honeypots = (
                sum(1 for path in filesystem.honeypot_paths() if path.is_file())
                if policy.trace
                else -1
            )
            # Layer 4: resource caps.
            command, limit_mechanism = limits.wrap_with_limits(command, policy)
            return self._spawn(
                command,
                policy,
                backend,
                limit_mechanism,
                seccomp_mode,
                seccomp_fd,
                trace_r_fd,
                trace_w_fd,
                trace_consumer,
                honeypots_planted=honeypots,
                pid_consumer=pid_consumer,
            )
        finally:
            if seccomp_fd >= 0:
                os.close(seccomp_fd)
            if seccomp_file:
                _remove_file(seccomp_file)
            if dbus_proxy:
                dbus_proxy.stop()

    def _spawn(
        self,
        command: list[str],
        policy: Policy,
        backend: str,
        limit_mechanism: str,
        seccomp_mode: str,
        seccomp_fd: int,
        trace_r_fd: int = -1,
        trace_w_fd: int = -1,
        trace_consumer: Callable[[str], None] | None = None,
        honeypots_planted: int = -1,
        pid_consumer: Callable[[int], None] | None = None,
    ) -> SandboxResult:
        """
        Spawn the prepared command and watch its whole process group.

        Args:
            command (list[str]): The command to run.
            policy (Policy): The applied policy.
            backend (str): The backend name, for the result.
            limit_mechanism (str): The resource mechanism that was applied.
            seccomp_mode (str): The seccomp mode that was applied.
            seccomp_fd (int): Open BPF descriptor to pass to the child.
            trace_r_fd (int): Read end of the trace pipe, -1 without trace.
            trace_w_fd (int): Write end of the trace pipe, -1 without trace.
            trace_consumer (Callable[[str], None] | None): Called with every
                complete trace line as it is observed, before the
                detection tables apply, or None when the trace stays
                internal. --debug prints its lines, --log streams them
                into run.log; both hands get the same picture.
            honeypots_planted (int): Decoys available for this run, -1 when
                the run has no trace and therefore no decoy detector.

        Returns:
            SandboxResult: The exit code, timing and captured output.

        Raises:
            SandboxLaunchError: If the backend could not be executed.

        """
        cgroup_used = limit_mechanism == "cgroup2"
        pass_descriptors = (seccomp_fd,) if seccomp_fd >= 0 else ()
        chunks: list[bytes] = []
        trace_chunks: list[bytes] = []
        trace_lost = False
        # Trace chunks can end mid-line; the buffer holds the tail of the
        # last chunk so the consumer always sees complete lines.
        trace_partial: str = ""
        output = ""
        code: int | None = None
        timed_out = False
        stopped = False
        # The monitor's kill reason, kept on the side (never inside the
        # sample-controlled stream) until the assembly below appends it
        # as the one trusted marker line.
        stop_reason: str | None = None

        start = time.monotonic()
        try:
            try:
                process = subprocess.Popen(
                    command,
                    # A scrubbed environment, not CoreBytes' own: bwrap is PID 1
                    # inside the box and --clearenv does not touch its own
                    # /proc/1/environ, so inheriting os.environ here would hand a
                    # detonated sample every secret we hold - the VirusTotal /
                    # Hybrid Analysis API keys among them (invariant 10). Only a
                    # PATH to find bwrap survives; the sample's own env is set
                    # via --setenv after --clearenv.
                    env=bwrap_spawn_env(),
                    # Spawn at a neutral "/" so the analyst's project dir does
                    # not leak via PWD / /proc/1/cwd into the box (the sample
                    # binary is already resolved to an absolute path above).
                    cwd=BWRAP_SPAWN_CWD,
                    # In trace mode the *wrapper's* stdin is the write end
                    # of the trace pipe, so the strace wrapper can send its
                    # syscall stream to /proc/self/fd/0. The wrapper then
                    # re-points the sample's own stdin at /dev/null (see
                    # backends.build_bwrap_command), so the sample never
                    # inherits the trace pipe and cannot inject into the
                    # trusted trace stream (finding #4).
                    stdin=trace_w_fd if trace_w_fd >= 0 else None,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    pass_fds=pass_descriptors,
                    preexec_fn=limits.limit_preexec(policy, cgroup_used),
                )
            except OSError as error:
                raise SandboxLaunchError(
                    f"{backend} failed to exec: {error}"
                ) from error

            if pid_consumer is not None:
                pid_consumer(process.pid)

            # The parent holds its own copy of the trace pipe's write
            # end; it must be dropped before the reader can ever see
            # EOF, otherwise a finished child would still look writable.
            if trace_w_fd >= 0:
                os.close(trace_w_fd)

            deadline = start + policy.timeout if policy.timeout else None
            descriptor = process.stdout.fileno()
            watched = [descriptor]
            if trace_r_fd >= 0:
                watched.append(trace_r_fd)

            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out = True
                    _kill_process_group(process)
                    break
                if process.poll() is not None:
                    break
                # Read in small slices so the monitor can act on behaviour
                # while the program is still running, instead of only
                # after it exits. The trace stream is the only judged
                # stream - the visible output is presented to the user
                # but kept out of detection, because a sample fully
                # controls what it prints.
                ready, _, _ = select.select(watched, [], [], 0.2)
                for source in ready:
                    chunk = os.read(source, 8192)
                    if not chunk:
                        # EOF: this stream gave everything it had.
                        if source == trace_r_fd:
                            # The tracer died before the run finished. From
                            # here on no syscall is observed, so a "clean"
                            # verdict would be indistinguishable from no
                            # monitoring at all.
                            trace_lost = True
                        watched.remove(source)
                        continue
                    if source == descriptor:
                        # Visible sample output is shown but never
                        # judged: everything a sample prints is fully
                        # sample-controlled, so a printed line shaped
                        # like a syscall could fake a finding - the
                        # same way the honest print-table was dropped.
                        # Detection runs on the trace stream only.
                        chunks.append(chunk)
                    else:
                        trace_chunks.append(chunk)
                        # --debug/--log see each line before the signal
                        # tables run on the same stream: the picture the
                        # viewer gets never runs ahead of the judgement.
                        trace_partial = _emit_trace_chunk(
                            chunk, trace_partial, trace_consumer
                        )
                        stream_tail = b"".join(trace_chunks)[
                            -8000:
                        ]  # Detection lives in the monitoring package,
                        # killing here: the handler reports, the loop
                        # decides.
                        finding = self.monitor.scan(
                            stream_tail.decode("utf-8", errors="replace")
                        )
                        if finding is not None:
                            stopped = True
                            # The reason is kept on the side, not in the
                            # captured stream: the sample controls that
                            # stream, so the real marker is appended
                            # AFTER every sample-controlled byte was
                            # sanitized (see the assembly below) - a
                            # sample that prints its own "[sandbox]
                            # signal:" line cannot impersonate the
                            # runtime any more.
                            stop_reason = finding.reason
                            _kill_process_group(process)
                            break
                if stopped:
                    break

            leftover, _ = process.communicate()
            code = process.returncode
            # communicate() hands back bytes (the pipes are byte mode); the
            # decoded string is built once from the whole stream. The str
            # append path only exists for callers of run() that use text
            # pipes - there are none today, kept for honesty.
            if isinstance(leftover, bytes):
                output = (b"".join(chunks) + leftover).decode("utf-8", errors="replace")
            else:
                output = b"".join(chunks).decode("utf-8", errors="replace") + leftover
            # Every captured byte up to here is sample-controlled, so a
            # printed "[sandbox] signal:" line would impersonate the
            # runtime; the strip removes every such line and the real
            # reason - known only to the sandbox itself - is appended
            # as the single trusted marker the verdict layer reads.
            output = strip_kill_markers(output)
            if trace_lost or (
                policy.trace and not trace_chunks and code not in (0, None)
            ):
                # Trusted runtime event: the sample must never turn a lost
                # tracer into a clean verdict.
                output += (
                    "\n[sandbox] signal: monitoring lost before sample exit; "
                    "verdict is inconclusive\n"
                )
            if stop_reason is not None:
                # The kill reason is noted in the visible output stream
                # itself: a chatty strace run scrolls evidence out of
                # the stored tail, and the verdict layer reads this very
                # text - without the marker a stop would look like a
                # mystery kill and the model could still call the file
                # clean.
                output += f"\n[sandbox] signal: {stop_reason}\n"
            elif timed_out and not trace_lost:
                # A sample still alive at the policy timeout was never
                # observed to finish: it may be stalling its payload past
                # the watchdog, so the run is inconclusive, never clean
                # (finding #16). Trusted runtime event, like monitoring
                # lost - only appended when no behaviour finding already
                # stopped the run (a real finding outranks the timeout).
                output += (
                    "\n[sandbox] signal: sample still running at the policy "
                    "timeout; verdict is inconclusive\n"
                )
            elif code in SANDBOX_SAMPLE_NOEXEC_CODES and not stopped and not trace_lost:
                # The backend started, but the SAMPLE itself never ran: its exec
                # was refused (126, found but not executable - the common case
                # for a freshly downloaded sample that was never made
                # executable) or the program was not found (127). There is no
                # behavioural evidence because the sample never executed, so the
                # run is inconclusive, never clean - a detonation that could not
                # run the file must not read like one that ran and did nothing
                # (the verdict then rests on static and reputation evidence,
                # invariant 8, exactly like the timeout and lost-tracer cases).
                output += (
                    "\n[sandbox] signal: the sandbox could not run the sample "
                    f"(exit {code}, not executable); verdict is inconclusive\n"
                )
            # Drain the trace stream the same way: after the process dies
            # the tracer stops writing, so the reader reaches EOF quickly.
            while trace_r_fd >= 0 and select.select([trace_r_fd], [], [], 0.1)[0]:
                data = os.read(trace_r_fd, 65536)
                if not data:
                    break
                trace_chunks.append(data)
                trace_partial = _emit_trace_chunk(data, trace_partial, trace_consumer)
            # The last trace chunk usually ends without a newline; those
            # bytes are still part of the run, so flush them across too.
            if trace_consumer is not None and trace_partial:
                trace_consumer(trace_partial)
        finally:
            if trace_r_fd >= 0:
                os.close(trace_r_fd)
            if trace_w_fd >= 0:
                try:
                    # Already closed after a successful spawn; the error
                    # path relies on this fallback, not on fd leaks.
                    os.close(trace_w_fd)
                except OSError:
                    pass

        # Annotate-only plugin monitors (user plugins without stop authority)
        # observe the same trusted trace but never stop the run. Their findings
        # are appended as non-evidence "[sandbox] note:" hints AFTER every
        # sample-controlled byte was sanitized (strip_kill_markers above removed
        # any marker a sample printed), so a sample can neither forge a note nor,
        # because the verdict layer reads only "[sandbox] signal:", turn one into
        # evidence (invariant 5). notes() is a no-op when no annotating monitor
        # is configured.
        notes = getattr(self.monitor, "notes", None)
        if callable(notes):
            note_tail = (
                b"".join(trace_chunks).decode("utf-8", errors="replace")
                if trace_chunks
                else ""
            )
            for note in notes(note_tail):
                output += f"\n[sandbox] note: {note.reason}\n"

        duration = time.monotonic() - start

        if (
            code not in (0, None)
            and not timed_out
            and not stopped
            and any(pattern in output for pattern in SANDBOX_LAUNCH_FAILURE_PATTERNS)
        ):
            first_line = next(
                (line for line in output.splitlines() if line.strip()),
                "unknown error",
            )
            raise SandboxLaunchError(
                f"sandbox failed to start ({backend}): {first_line}"
            )

        return SandboxResult(
            pid=process.pid,
            exit_code=code,
            timed_out=timed_out,
            duration_seconds=round(duration, 3),
            backend=backend,
            limits=limit_mechanism,
            seccomp=seccomp_mode,
            stopped=stopped,
            output=output[-8000:],
            trace=trace_chunks
            and b"".join(trace_chunks)[-8000:].decode("utf-8", errors="replace")
            or "",
            honeypots_planted=honeypots_planted,
        )


def _emit_trace_chunk(
    chunk: bytes,
    trace_partial: str,
    trace_consumer: Callable[[str], None] | None = None,
) -> str:
    """
    Emit the trace lines one readable chunk completes and keep the rest.

    A chunk can end in the middle of a syscall line (a 4096-byte
    argument string, for example, spans many chunks). Splitting every
    chunk on its own would show half a line as two lines; instead the
    bytes after the last newline ride in ``trace_partial`` until the
    next chunk completes the line. The spelled-out return keeps the
    caller as the single owner of the partial buffer: pure function,
    no closure to lose.

    Also returns when no consumer is wired (neither --debug nor --log):
    the trace stays an internal evidence stream inside ``trace_chunks``.

    Args:
        chunk (bytes): Raw trace bytes as the tracer just flushed them.
        trace_partial (str): Incomplete tail of the previous chunk.
        trace_consumer (Callable[[str], None] | None): Called with every
            complete trace line as it is observed (the --debug/--log
            stream), or None to merely advance the partial state.

    Returns:
        str: The still-incomplete tail the next chunk will complete.

    """
    if trace_consumer is None:
        return trace_partial
    text = trace_partial + chunk.decode("utf-8", errors="replace")
    lines = text.split("\n")
    trace_partial = lines.pop()
    for line in lines:
        trace_consumer(line)
    return trace_partial


def _build_command(
    policy: Policy,
    binary: str,
    argv: list[str],
    seccomp_file: str | None,
    dbus_socket: str | None,
) -> list[str]:
    """
    Build the backend command line for one run.

    Args:
        policy (Policy): The policy to apply.
        binary (str): The program to run.
        argv (list[str]): Arguments for the program.
        seccomp_file (str | None): Compiled BPF filter path.
        dbus_socket (str | None): Filtered D-Bus socket path.

    Returns:
        list[str]: The complete command ready to spawn.

    """
    return backends.build_bwrap_command(
        policy,
        binary,
        argv,
        seccomp_path=seccomp_file,
        dbus_socket=dbus_socket,
    )


def _resolve_backend() -> str:
    """
    Pick the sandbox backend to use on this host.

    bubblewrap is the backend of CoreBytes because it is rootless and has
    a tiny attack surface.

    Returns:
        str: "bwrap".

    Raises:
        RuntimeError: If bubblewrap is not installed.

    """
    if shutil.which("bwrap"):
        return "bwrap"
    raise RuntimeError("no sandbox backend found (need bwrap)")


def _remove_file(path: str) -> None:
    """
    Delete a temporary file, ignoring the case where it is already gone.

    Args:
        path (str): The file to remove.

    """
    try:
        os.unlink(path)
    except OSError:
        pass


def _kill_process_group(process: subprocess.Popen) -> None:
    """
    Kill a process and everything it started.

    A sandboxed program runs in its own process group because it is
    started with start_new_session. Killing the group guarantees no child
    of the program survives a timeout.

    Args:
        process (subprocess.Popen): The process whose group to kill.

    """
    for signal_id in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(os.getpgid(process.pid), signal_id)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=2)
            return
        except subprocess.TimeoutExpired:
            continue


@dataclass
class DbusProxy:
    """
    A filtered D-Bus session bus for the sandbox.

    Instead of mounting the host session bus (which would let the program
    call every service of the desktop), xdg-dbus-proxy exposes a socket
    that only forwards the names listed in the policy.

    Attributes:
        process: The running xdg-dbus-proxy process.
        socket: Path of the filtered socket inside the temp folder.
        folder: The temporary folder holding the socket.

    """

    process: subprocess.Popen
    socket: str
    folder: tempfile.TemporaryDirectory

    def stop(self) -> None:
        """
        Stop the proxy and remove its temporary folder.

        """
        try:
            self.process.terminate()
            self.process.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            pass
        self.folder.cleanup()


def _start_dbus_proxy(policy: Policy) -> DbusProxy | None:
    """
    Start a filtered D-Bus session bus when the tools are available.

    Args:
        policy (Policy): The policy whose dbus_talk names are allowed.

    Returns:
        DbusProxy | None: The running proxy, or None when it cannot start.

    """
    proxy = shutil.which("xdg-dbus-proxy")
    bus_address = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if not proxy or not bus_address:
        return None

    folder = tempfile.TemporaryDirectory(prefix="corebytes-dbus-")
    socket = os.path.join(folder.name, "bus")
    command = [proxy, bus_address, socket, "--filter"]
    for name in policy.dbus_talk or ("org.freedesktop.portal.Desktop",):
        command += [f"--talk={name}"]

    process = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    for _ in range(50):
        if Path(socket).exists():
            return DbusProxy(process=process, socket=socket, folder=folder)
        time.sleep(0.02)

    process.terminate()
    folder.cleanup()
    return None
