"""
Windows Sandbox Module

Checks if the sandbox folder exists for Windows, resolves the policy
for the given file and executes untrusted code in the Sandboxie box.

The engine turns a Policy into Sandboxie box settings and a Sysmon
tail, runs the program, and returns its exit code and captured output.
It never raises for a non-zero program exit; it only raises
(SandboxLaunchError) when the box itself could not start, so a caller
never mistakes "sandbox broken" for "attack caught".

The watch loop mirrors the Linux _spawn semantics step by step, with
one structural difference: Windows has no select() over pipes, so the
loop runs on a fixed cadence and the Sysmon stream arrives from a tail
thread through a queue instead of an fd read.
"""

import ctypes
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from corebytes.config.configs import (
    SANDBOX_CONFIG_FOLDER,
    SANDBOXIE_EMPTY_BOX_READS,
    SANDBOXIE_LAUNCH_WINDOW_SECONDS,
    SANDBOXIE_POLL_SECONDS,
    SANDBOXIE_REAP_TIMEOUT_SECONDS,
    SYSMON_SETTLE_GRACE_SECONDS,
    SYSMON_SETTLE_QUICK_SECONDS,
)
from corebytes.config.constants import (
    SANDBOXIE_KILL_EXIT_CODE,
    WINDOWS_BOX_LAUNCHER_NAME,
)
from corebytes.monitoring import MonitorHandler, handler_for_platform
from corebytes.sandbox.result import (
    SandboxLaunchError,
    SandboxResult,
    inconclusive_marker,
    strip_control_codes,
    strip_kill_markers,
)
from corebytes.sandbox.windows import box
from corebytes.sandbox.windows.hidden import hidden_kwargs
from corebytes.sandbox.windows.policy import Policy, resolve_policy
from corebytes.sandbox.windows.spawn_env import (
    box_launcher_source,
    launcher_env_args,
    sandbox_spawn_env,
)
from corebytes.sandbox.windows.sysmon import SysmonTrace


def _is_elevated() -> bool:
    """
    Tell whether this process can configure and drive a Sandboxie box.

    A Windows detonation needs an administrator token: the Sandboxie box
    is configured by writing the machine-wide ``Sandboxie.ini`` and
    reloading the service, the offline box installs a global WFP network
    filter, and the Sysmon runtime monitor reads an admin-guarded event
    channel. Without the token the box is never configured, so the sample
    would otherwise run in a half-built or absent box - a confinement
    weakening (invariant 1). The gate exists to fail closed with a clear
    reason instead (invariant 8).

    The requirement is Windows-specific: on any other platform (including
    the CI host that exercises this module through stubs) the question
    does not apply, so the helper reports True and the gate never fires.
    If the Windows API call itself cannot be made, the helper also
    reports True rather than block a legitimate run: the box
    configuration that follows still fails closed on its own if the token
    is truly missing, and the launch-failure path now marks that run
    inconclusive, never clean.

    Returns:
        bool: True when the run may proceed (elevated, or not Windows, or
            the check could not run); False only when Windows reports a
            non-elevated token.

    """
    if sys.platform != "win32":
        return True
    try:
        # IsUserAnAdmin returns non-zero when the process runs with an
        # elevated administrator token; it is the same check the shell
        # uses to decide the UAC shield.
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        # The box configuration downstream fails closed on its own if the
        # token is genuinely missing; an unanswerable check must not block
        # a legitimate elevated run.
        return True


def _build_tail(sample_path: str, box_name: str) -> SysmonTrace:
    """
    Create the Sysmon tail for one run.

    A module-level factory keeps the Windows plumbing out of tests: a
    stub tail with the same poll_lines/stop surface is slotted in here,
    so the watch loop's semantics are exercised without Sysmon.

    Args:
        sample_path (str): Absolute path of the binary about to run - it
            anchors the tail's ancestry filter.
        box_name (str): The box the sample runs in - supplies the
            Sandboxie copy-path spelling the boxed image is reported
            under (see box.boxed_image_paths).

    Returns:
        SysmonTrace: A fresh, not-yet-started tail.

    """
    return SysmonTrace(
        sample_path=sample_path,
        extra_seeds=box.boxed_image_paths(sample_path, box_name),
    )


def _safe_decode(data: bytes) -> str:
    """
    Decode a captured output chunk without ever raising.

    Windows console output is not UTF-8 by default (mbcs code pages) and
    may be anything the sample wrote; the evidence stream just needs to
    survive parsing, not to be byte-perfect.

    Args:
        data (bytes): Raw bytes from a pipe or redirect file.

    Returns:
        str: Decoded text, replacement characters for broken bytes.

    """
    for encoding in ("utf-8", "mbcs", "latin-1"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


class WindowsSandbox:
    """
    A sandbox for running Windows executables inside a Sandboxie box.

    """

    def __init__(
        self,
        config_folder: Path = SANDBOX_CONFIG_FOLDER,
        monitor: MonitorHandler | None = None,
    ):
        """
        Initializes the WindowsSandbox with the specified configuration folder.

        Args:
            config_folder (Path): Folder for saved policies.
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
        # Same contract as the Linux box: a caller-injected monitor is
        # respected as-is (tests, custom detector chains); when the
        # sandbox builds its own, run() rebuilds it per policy intent,
        # because the signal rows are policy-aware.
        self._monitor_injected = monitor is not None
        self.monitor = (
            monitor if monitor is not None else handler_for_platform("windows")
        )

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
            policy (Policy | None): The platform policy to apply, or None
                for the platform's resolved default for this file.
            trace_consumer (Callable[[str], None] | None): Called with every
                complete event trace line as it is observed, or None when
                the trace stays an internal evidence stream
                (--debug/--log wire their own consumer).
            pid_consumer (Callable[[int], None] | None): Receives the
                sample's host PID once the box reports it, so the GUI can
                show a live PID just like the Linux backend.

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
            # it and refuses to clear the file, and the reason (e.g. the
            # elevation requirement above) rides along for the log.
            self.last_output = inconclusive_marker(str(error))
            self.last_result = None
            return -1

        self.backend = result.backend
        # Strip terminal control codes before the sample's output is shown or
        # logged: a sample must not drive the analyst's terminal with ANSI
        # escapes (finding #21).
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
        return result.exit_code if result.exit_code is not None else -1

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

        Args:
            file_path (Path): The program to run.
            argv (list[str] | None): Arguments for the program.
            policy (Policy | None): The policy to apply. When None, the
                per-file policy is resolved: a companion TOML named
                after the file stem if one exists, else the detonate
                default. The policy decides whether the Sysmon tail
                exists at all (trace flag); the consumer decides who
                receives the trace lines.
            trace_consumer (Callable[[str], None] | None): Called with
                every complete trace line as it is observed, or None
                when the trace stays an internal evidence stream.
            pid_consumer (Callable[[int], None] | None): Receives the
                sample's host PID once the box reports it.

        Returns:
            SandboxResult: The exit code, timing and captured output.

        Raises:
            FileNotFoundError: If the program does not exist.
            SandboxLaunchError: If the sandbox could not start.

        """
        if not file_path.exists():
            raise FileNotFoundError(f"Executable {file_path} not found")

        file_path = Path(file_path).resolve()
        argv = list(argv or [])
        if policy is None:
            policy = resolve_policy(file_path, self.config_folder)
        policy = policy.expand()
        if not self._monitor_injected:
            # The signal rows are scoped by intent, exactly like on
            # Linux: the detector chain is rebuilt here, once per run,
            # resolved from the same policy that confines the run.
            self.monitor = handler_for_platform("windows", intent=policy.intent)

        # Fail closed before anything is configured if this process cannot
        # own the box: writing the machine-wide Sandboxie.ini, installing the
        # global WFP network wall and reading the Sysmon channel all need an
        # administrator token. Without it the box would be half-built or
        # absent and the sample would run less confined than its policy says
        # (invariants 1 and 8). Raising here routes into the launch-failure
        # path, which marks the run inconclusive - never clean - and prints
        # this actionable reason.
        if not _is_elevated():
            raise SandboxLaunchError(
                "Windows detonation needs administrator rights: the Sandboxie "
                "box, its network wall and the Sysmon monitor all require an "
                "elevated token. Relaunch CoreBytes as administrator and try "
                "again."
            )

        start_exe = box.find_start_exe()
        name = box.box_name(policy.name)
        box.ensure_box(
            name=name,
            # "none" is the blocking mode (see NETWORK_MODES): the box
            # gets the NetworkAccess wall; only a "host" policy leaves
            # the box open.
            offline=policy.network != "host",
            auto_delete=policy.home_mode == "tmpfs",
            start_exe=start_exe,
            intent=policy.intent,
            sample_path=file_path,
            # The admin-drop choice rides on the policy, not a global, so a
            # detonate run strips the token while an app policy keeps it.
            drop_admin=policy.drop_admin,
        )
        honeypots = -1
        if policy.trace:
            # The decoys live in the box's copy folder and must exist
            # before the sample (and the Sysmon bookmark) start: the
            # planter is CoreBytes itself, whose events the tree filter
            # ignores, so the decoy detector can only ever fire on the
            # sample's own file statements. A failed plant is best-effort
            # for the run but must be reported, not silently "clean".
            honeypots = len(box.plant_honeypots(name))

        # The Sysmon tail takes its bookmark before the sample starts so
        # the stream holds only what this run produced; without the
        # trace flag no stream exists and nothing is judged (the box
        # alone confines the run, like a Linux run without strace).
        tail: SysmonTrace | None = None
        if policy.trace:
            # Constructed through the module factory so tests can slip
            # a stub tail in without ever touching Windows plumbing.
            tail = _build_tail(str(file_path), name)
        try:
            if tail is not None:
                tail.start()
            return self._run_watched(
                start_exe,
                name,
                file_path,
                argv,
                policy,
                tail,
                trace_consumer,
                pid_consumer=pid_consumer,
                honeypots_planted=honeypots,
            )
        finally:
            if tail is not None:
                tail.stop()

    def _run_watched(
        self,
        start_exe: Path,
        box_name: str,
        file_path: Path,
        argv: list[str],
        policy: Policy,
        tail: SysmonTrace | None,
        trace_consumer: Callable[[str], None] | None,
        pid_consumer: Callable[[int], None] | None = None,
        honeypots_planted: int = -1,
    ) -> SandboxResult:
        """
        Spawn the sample in the box and watch the two evidence streams.

        Args:
            start_exe (Path): The resolved Start.exe.
            box_name (str): The prepared box.
            file_path (Path): The absolute sample path.
            argv (list[str]): The sample arguments.
            policy (Policy): The applied policy.
            tail (SysmonTrace | None): The started Sysmon tail, or None
                without the trace flag.
            trace_consumer (Callable[[str], None] | None): The --debug/
                --log stream receiver, or None (internal stream only).
            honeypots_planted (int): Decoys planted before the run, -1
                when there is no trace and no decoy detector.
            pid_consumer (Callable[[int], None] | None): Called once with
                the boxed sample's host PID as soon as /listpids reports it.

        Returns:
            SandboxResult: The exit code, timing and captured streams.

        Raises:
            SandboxLaunchError: When the sample never appeared in the
                box (Sandboxie refused the launch).

        """
        # Sample output is never judged, so a redirect file instead of
        # live pipes costs the detection loop nothing (box.build_start_
        # command holds the why of the direct launch); it is read once
        # after the run ends, like the Linux box assembles its output
        # stream. A manual temp folder with an ignore_errors rmtree
        # beats TemporaryDirectory: a boxed child that outlives /wait
        # can still hold output.txt open, and a locked file must not
        # turn the run bookkeeping into a PermissionError.
        folder = tempfile.mkdtemp(prefix="corebytes-sandbox-")
        # The box launcher is the box target (not the sample directly): it clears
        # the environment Sandboxie rebuilt from the registry and re-execs the
        # sample with only the identity-free allowlist, closing the registry-env
        # identity residual. It must run from a ReadFilePath'd, non-closed folder,
        # so it rides in the sample's parent (which the detonate box re-opens
        # read-only) for the run. The copy fails CLOSED: without the scrubbed-env
        # launcher the sample must not run (invariant 8), so a staging error is a
        # SandboxLaunchError, never a fallback to a direct, un-scrubbed launch.
        _parent = Path(file_path).parent
        launcher = _parent / WINDOWS_BOX_LAUNCHER_NAME
        # Never overwrite the sample: if it is itself named like the launcher
        # (a sample controls its own name), stage under a reserved alternate so
        # the two paths differ and any sample can still be analysed.
        if Path(file_path).name.lower() == WINDOWS_BOX_LAUNCHER_NAME.lower():
            launcher = _parent / f"_{WINDOWS_BOX_LAUNCHER_NAME}"
        try:
            try:
                shutil.copyfile(box_launcher_source(), launcher)
            except OSError as error:
                raise SandboxLaunchError(
                    f"sandboxie box launcher could not be staged: {error}"
                ) from error
            out_file = Path(folder) / "output.txt"
            command = box.build_start_command(
                start_exe,
                box_name,
                launcher,
                str(file_path),
                argv,
                launcher_env_args(),
            )
            start = time.monotonic()
            try:
                # The redirect handle replaces the old cmd `> file`
                # wrapper, which deadlocked the sandboxed console
                # plumbing; the write side belongs to this process, so
                # the handle lives exactly as long as the launch.
                with out_file.open("wb") as output_stream:
                    process = subprocess.Popen(
                        command,
                        stdout=output_stream,
                        stderr=subprocess.STDOUT,
                        # Defence in depth, layer one: Start.exe (and so the box
                        # process tree) never even holds CoreBytes' secrets.
                        # Sandboxie does not sanitize the process environment, so
                        # the box would otherwise inherit CoreBytes' own - the API
                        # keys loaded from .env (invariant 10). Spawn from a
                        # minimal, built-from-scratch allowlist env instead. Layer
                        # two is the box launcher (command above): Sandboxie
                        # re-injects the registry environment (HKLM/HKCU) for the
                        # process it launches directly, so the launcher clears
                        # that and re-execs the sample with the same allowlist,
                        # closing the registry-PATH identity residual too.
                        env=sandbox_spawn_env(),
                        **hidden_kwargs(),
                    )
            except OSError as error:
                raise SandboxLaunchError(
                    f"sandboxie failed to exec: {error}"
                ) from error

            trace_chunks: list[bytes] = []
            output_chunks: list[bytes] = []
            signal_reason: str | None = None
            timed_out = False
            launch_failed = False
            saw_start = False
            sample_pid: int | None = None
            # Consecutive empty /listpids reads after the sample was seen
            # alive. The run ends only after SANDBOXIE_EMPTY_BOX_READS of them
            # in a row, so a single transient empty read (a Sandboxie blip)
            # cannot cut a live detonation short - /listpids is reliable but
            # never the sole oracle for "run over".
            empty_box_reads = 0
            deadline = start + policy.timeout if policy.timeout else None

            # The wrapper exits as soon as the spawn request left its
            # hands; the run itself is over when Start.exe /listpids
            # shows an empty box. /wait is never trusted on this
            # platform: its completion signal wedges for any launch
            # after the first one (5.74.0 on Windows 26200 consumers,
            # restart-proof), so the pid probe is the one wait oracle
            # that came back correct in every restart/box-repeat test.
            # The pid list and the trace stream are joint oracles: any
            # pid or any process-create line is proof the sample runs,
            # then an empty box ends the run; an eventless empty box
            # inside SANDBOXIE_LAUNCH_WINDOW_SECONDS could still be a
            # spawn that has not surfaced yet, and only the window
            # expiry without either oracle is the launch refusal.
            while True:
                prior_chunks = len(trace_chunks)
                signal_reason = self._drain_trace(tail, trace_chunks, trace_consumer)
                if signal_reason is not None:
                    break
                # The trace stream is launch proof too: a boxed process
                # that died within one 0.3 s poll still left its own
                # Sysmon process-create line on the stream, and the
                # launch window must not misread that as a refusal.
                if len(trace_chunks) > prior_chunks:
                    saw_start = True
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out = True
                    box.terminate_box(box_name, start_exe)
                    break
                # sample_only: the box's services cluster stays resident
                # for the whole box lifetime (see box.list_box_pids), an
                # unfiltered list can never read empty and the run
                # would never end.
                pids = box.list_box_pids(box_name, start_exe, sample_only=True)
                if pids:
                    saw_start = True
                    # A live read clears the empty-run-over debounce: only a
                    # run of empties in a row, never one interrupted by a live
                    # read, ends the run.
                    empty_box_reads = 0
                    if sample_pid is None:
                        # /listpids returns host PIDs of the boxed sample;
                        # report the first one immediately so the GUI can
                        # show a live PID instead of a dash/None.
                        sample_pid = pids[0]
                        if pid_consumer is not None:
                            pid_consumer(sample_pid)
                elif saw_start:
                    # Had a process, has none. Do not end on a single empty
                    # read: /listpids can momentarily read an empty box while
                    # the sample still runs (a timing blip, a box service
                    # cluster mid-restart). Require SANDBOXIE_EMPTY_BOX_READS
                    # empties in a row so the run ends only once the box is
                    # genuinely, repeatedly empty - the trace stream and the
                    # policy deadline remain independent backstops.
                    empty_box_reads += 1
                    if empty_box_reads >= SANDBOXIE_EMPTY_BOX_READS:
                        break
                elif (
                    process.poll() is not None
                    and time.monotonic() - start > SANDBOXIE_LAUNCH_WINDOW_SECONDS
                ):
                    # Nothing surfaced within the launch window AND the box
                    # launcher has itself exited: no process, no trace event,
                    # and nothing is still blocked on a running sample -
                    # Sandboxie refused the launch. The first output line
                    # carries Start.exe's own complaint for the log.
                    #
                    # The launcher-exited guard matters: cb_box_launcher runs
                    # the sample with Command::status() and stays alive for as
                    # long as the sample runs, so a launcher that is STILL alive
                    # proves the sample is running even when the sample_only pid
                    # filter has not surfaced its pid yet (a heavy GUI app such
                    # as a browser in a locked-down detonate box takes well over
                    # the launch window to settle, and its pid can be filtered
                    # as a box service meanwhile). Treating that as a refusal
                    # crashed the whole run with SandboxLaunchError; instead keep
                    # watching until the policy deadline, where it ends as an
                    # inconclusive timeout like any other long-running sample.
                    launch_failed = True
                    break
                # /listpids is itself a subprocess call with real cost;
                # a 0.3 s tick keeps the detection latency in the same
                # order as the Linux select loop's 0.2 s ticks without
                # turning the box query into a syscall storm.
                time.sleep(SANDBOXIE_POLL_SECONDS)

            if signal_reason is not None or timed_out:
                # One kill for every stop path: the monitor finding and
                # the wall-clock go through the same /terminate turn.
                box.terminate_box(box_name, start_exe)

            # The bounded catch-up keeps the trace complete (the Linux
            # box flushes its pipe after exit the same way); the final
            # tick sweeps whatever the catch-up left queued. A detonation
            # waits the full grace (not a quiet-bail): a phone-home's
            # Sysmon DNS event can land a second or more after the sample
            # already exited, so "the stream went quiet" is not proof the
            # run is judged - only the grace expiring is.
            settle_grace = (
                SYSMON_SETTLE_GRACE_SECONDS
                if policy.intent == "detonate"
                else SYSMON_SETTLE_QUICK_SECONDS
            )
            signal_reason = signal_reason or self._settle_trace(
                tail, trace_chunks, trace_consumer, settle_grace
            )
            if signal_reason is None:
                signal_reason = self._drain_trace(
                    tail, trace_chunks, trace_consumer, final=True
                )
            if not launch_failed:
                # Racing pids can appear between the decision and here;
                # one last terminate sweep is cheap and safe either way.
                if box.list_box_pids(box_name, start_exe, sample_only=True):
                    box.terminate_box(box_name, start_exe)
            try:
                process.wait(timeout=SANDBOXIE_REAP_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                # Start.exe has not returned in the reap window. This is the
                # GUI-app case: the box launcher runs the sample with
                # Command::status() and so blocks until the sample exits, and a
                # browser (or any app that stays open) never does. The box was
                # already terminated above, but the host-side Start.exe can
                # outlive that teardown by longer than the window. Force it down
                # rather than let an uncaught TimeoutExpired crash the whole run
                # with a raw subprocess error. Fail closed: the box is
                # terminated, so the sample cannot still be running - one more
                # terminate sweep, then kill Start.exe and reap it.
                box.terminate_box(box_name, start_exe)
                process.kill()
                try:
                    process.wait(timeout=SANDBOXIE_REAP_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    # The reap handle is wedged, but the box is terminated and
                    # the process killed, so the run is over regardless; do not
                    # block the analysis on a wait that will not complete.
                    pass

            # The stream tail came in as complete lines; the loop over
            # the bytes list keeps the same tail-8000 evidence view as
            # the Linux sandbox stores in SandboxResult.trace.
            try:
                captured = out_file.read_bytes()
            except OSError:
                captured = b""
            raw_output = _safe_decode(captured)
            # The captured stream is sample-controlled, so every line that
            # already wears the trusted marker shape is an impersonation
            # attempt and is stripped - ALWAYS, exactly like the Linux
            # sandbox, not only when a real signal is appended (finding #7).
            # A sample that exits on its own (no signal_reason) could
            # otherwise leave a forged "[sandbox] signal: did nothing wrong"
            # line that the verdict layer would read as the trusted stop.
            raw_output = strip_kill_markers(raw_output)
            if signal_reason is not None:
                # The kill reason is noted in the visible output stream
                # itself: the verdict layer reads this very text, and
                # without the marker a stop would look like a mystery
                # exit (comment in the Linux _spawn carries over).
                raw_output += f"\n[sandbox] signal: {signal_reason}\n"
            elif timed_out:
                # A sample still alive at the policy timeout was never
                # observed to finish, so the run is inconclusive, never
                # clean (finding #16) - the same trusted marker the Linux
                # sandbox appends. Only when no behaviour finding stopped it.
                raw_output += (
                    "\n[sandbox] signal: sample still running at the policy "
                    "timeout; verdict is inconclusive\n"
                )
            # Annotate-only plugin monitors observe the same trusted Sysmon trace
            # but never stop the run; their findings become non-evidence
            # "[sandbox] note:" hints, appended AFTER the sample-controlled bytes
            # were sanitized (so a sample cannot forge one) and ignored by the
            # verdict layer, exactly as on Linux (invariant 5). No-op without an
            # annotating monitor.
            notes = getattr(self.monitor, "notes", None)
            if callable(notes):
                note_tail = _safe_decode(b"".join(trace_chunks))
                for note in notes(note_tail):
                    raw_output += f"\n[sandbox] note: {note.reason}\n"
            output_chunks.append(raw_output.encode("utf-8", errors="replace"))

            if launch_failed:
                first_line = next(
                    (line for line in raw_output.splitlines() if line.strip()),
                    "no output captured",
                )
                raise SandboxLaunchError(
                    f"sandboxie failed to start the sample: {first_line}"
                )

            if policy.home_mode == "tmpfs":
                # Throw the box contents away: one detonation leaves no
                # ransomware droppings behind for the next run to trip
                # over - the tmpfs home is thrown away like on Linux.
                box.delete_box_contents(box_name, start_exe)

            # The sample's own console exit code is not observable in
            # the pid-wait scheme (Start.exe only carries it back under
            # /wait, whose signal wedges the launcher); the sandbox
            # reports how the run ended: 0 for the own-exit path, the
            # hard-kill code for every path where the box was thrown
            # out from under the sample.
            watched_rc = process.returncode or 0
            final_rc = (
                SANDBOXIE_KILL_EXIT_CODE
                if (signal_reason is not None or timed_out)
                else watched_rc
            )
            return SandboxResult(
                pid=sample_pid,
                exit_code=final_rc,
                timed_out=timed_out,
                duration_seconds=round(time.monotonic() - start, 3),
                backend="sandboxie",
                limits="none",
                seccomp="off",
                stopped=signal_reason is not None,
                # b"".join is one string here; kept zero-slice because
                # the output already carries its own tail marking below.
                output=raw_output[-8000:],
                trace=_safe_decode(b"".join(trace_chunks)[-8000:]),
                honeypots_planted=honeypots_planted,
            )
        finally:
            shutil.rmtree(folder, ignore_errors=True)
            # Remove the launcher staged beside the sample. A boxed child that
            # outlived the launch can still hold it, and a locked file must not
            # turn the run bookkeeping into an error - the same reasoning as the
            # output folder's ignore_errors rmtree above.
            try:
                launcher.unlink()
            except OSError:
                pass

    def _drain_trace(
        self,
        tail: SysmonTrace | None,
        trace_chunks: list[bytes],
        trace_consumer: Callable[[str], None] | None,
        final: bool = False,
    ) -> str | None:
        """
        Read new trace lines, feed the consumer and scan the tail stream.

        The visible output is never judged (the sample fully controls
        what it prints - same honesty rule as the Linux box); only the
        Sysmon stream feeds the signal tables and the decoy detector.

        Args:
            tail (SysmonTrace | None): The Sysmon tail, or None.
            trace_chunks (list[bytes]): Accumulated trace bytes.
            trace_consumer (Callable[[str], None] | None): The consumer,
                or None to keep the stream internal.
            final (bool): True after the process died, when the lines
                already fetched must all be scanned (Linux flushes its
                partial stream buffer the same way).

        Returns:
            str | None: The finding reason when the monitor chain
                demands a kill, otherwise None.

        """
        if tail is None:
            return None
        lines = tail.poll_lines()
        if not lines and not final:
            return None
        chunk = ("\n".join(lines) + "\n").encode("utf-8", errors="replace")
        trace_chunks.append(chunk)
        for line in lines:
            if trace_consumer is not None:
                trace_consumer(line)
        # The new events are judged before the evidence window: a
        # runaway batch (event storms are real: meterpreter-class
        # samples) can push its own early lines past the last-8000
        # view before any scan runs, so the batch is scanned alone
        # first and the tail view stays the fallback.
        finding = self.monitor.scan(_safe_decode(chunk))
        if finding is None:
            stream_tail = _safe_decode(b"".join(trace_chunks))[-8000:]
            finding = self.monitor.scan(stream_tail)
        return finding.reason if finding is not None else None

    def _settle_trace(
        self,
        tail: SysmonTrace,
        trace_chunks: list[bytes],
        trace_consumer: Callable[[str], None] | None,
        grace: float = SYSMON_SETTLE_GRACE_SECONDS,
    ) -> str | None:
        """
        Catch up on events that were still in flight when the run ended.

        The boxed program dies in under a second, faster than the wevtutil
        poller's cadence: /wait returning does not mean the channel drained.

        A detonation (the long grace) polls the WHOLE grace window and never
        bails on a quiet stream. Some evidence is latency-bound, not
        order-bound: the Windows DNS client flushes a query event (Sysmon
        event 22) to the channel a second or more after the call, so a sample
        that phones home and exits leaves a gap of silence before its event
        surfaces. A quiet-bail here mistook that gap for "the run is judged"
        and let short-lived phone-homes through (lab: caught ~1 in 6; see
        SYSMON_SETTLE_GRACE_SECONDS). Waiting the full grace closes that gap
        and still returns the instant a finding fires. A short, non-detonate
        grace keeps the old quiet-bail responsiveness, since those runs are
        not judged on a late phone-home.

        Args:
            tail (SysmonTrace): The running trace tail.
            trace_chunks (list[bytes]): Accumulated trace bytes.
            trace_consumer (Callable[[str], None] | None): The
                downstream trace receiver, or None.
            grace (float): How long to keep polling after the box emptied.
                The detonate default waits the full window; a caller that
                passes the short quick grace keeps the quiet-bail.

        Returns:
            str | None: The finding reason, or None.

        """
        if tail is None:
            return None
        # Only the short, non-detonate grace is allowed to bail early on a
        # quiet stream; a detonation must wait the whole window so a laggy
        # phone-home event is never missed (fail toward detection).
        quiet_bail = grace <= SYSMON_SETTLE_QUICK_SECONDS
        deadline = time.monotonic() + grace
        empty_rounds = 0
        while time.monotonic() < deadline:
            if quiet_bail and empty_rounds >= 2:
                break
            grew = len(b"".join(trace_chunks))
            time.sleep(tail.poll_seconds)
            reason = self._drain_trace(tail, trace_chunks, trace_consumer)
            if reason is not None:
                return reason
            if len(b"".join(trace_chunks)) == grew:
                empty_rounds += 1
            else:
                empty_rounds = 0
        return None
