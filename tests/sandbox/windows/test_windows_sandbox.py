"""
Tests for the Windows sandbox runner.
The loop is exercised with a faked Popen and a faked Sysmon tail, so
the semantics (run to exit, monitor kill, timeout, launch failure, box
cleanup) are judged without Sandboxie or Sysmon on the host - the same
injection points the Linux sandbox tests use.
"""

import subprocess as std_subprocess
from pathlib import Path

import pytest

from corebytes.monitoring.base import MonitorFinding
from corebytes.sandbox.windows import box, sandbox as sandbox_module
from corebytes.sandbox.windows.sandbox import SandboxLaunchError, WindowsSandbox
from corebytes.sandbox.windows.policy import Policy


class FakeProcess:
    """
    The parts of Popen the watch loop touches.
    """

    def __init__(self, exit_after: int = 1, code: int | None = 0):
        self.returncode = None
        self.code = code
        self._polls = 0
        self._exit_after = exit_after

    def poll(self):
        self._polls += 1
        if self._polls > self._exit_after:
            self.returncode = self.code
            return self.returncode
        return None

    def wait(self, timeout=None):
        self.returncode = self.code if self._polls > self._exit_after else self.code
        return self.returncode


class FakeBlockingProcess:
    """
    A Start.exe that never returns on its own (the GUI-app case).

    wait() raises TimeoutExpired until kill() is called, so the test drives
    exactly the path where the box launcher is blocked on a sample that stays
    alive and the sandbox must force Start.exe down instead of crashing.
    """

    def __init__(self, code: int = 0):
        self.returncode = None
        self.code = code
        self._polls = 0
        self.killed = False

    def poll(self):
        # Appear once, then read empty so the pid oracle ends the loop.
        self._polls += 1
        if self._polls > 1:
            self.returncode = self.code
            return self.returncode
        return None

    def wait(self, timeout=None):
        if not self.killed:
            raise std_subprocess.TimeoutExpired(cmd="start.exe", timeout=timeout)
        self.returncode = self.code
        return self.returncode

    def kill(self):
        self.killed = True


class FakeTail:
    """
    The parts of SysmonTrace the watch loop touches.
    """

    def __init__(self, lines=None):
        self.poll_seconds = 0.01
        self._lines = list(lines or [])
        self.stopped = False

    def start(self):
        return 0

    def poll_lines(self):
        if self._lines:
            drained, self._lines = self._lines, []
            return drained
        return []

    def stop(self):
        self.stopped = True


class FakeMonitor:
    """
    Scan-only monitor: a finding for the trigger line, none otherwise.
    """

    def __init__(self, reason: str | None = None, trigger: str | None = None):
        self.reason = reason
        self.trigger = trigger
        self.scans: list[str] = []

    def scan(self, tail: str):
        self.scans.append(tail)
        if self.reason is None or self.trigger is None or self.trigger not in tail:
            return None
        return MonitorFinding(reason=self.reason, matched=self.trigger)


@pytest.fixture()
def wiring(monkeypatch, tmp_path):
    """
    Faked box plumbing: Popen, box calls and reinstallations.
    """
    # The detonate settle polls a multi-second grace so a laggy phone-home
    # event is not missed (see TestSettleGraceCatchesLaggyPhoneHome). The
    # run-loop tests do not exercise that lag, so shrink the grace to keep the
    # fake-tail clean-exit runs from each sleeping it out for real seconds.
    monkeypatch.setattr(sandbox_module, "SYSMON_SETTLE_GRACE_SECONDS", 0.02)
    monkeypatch.setattr(
        sandbox_module.box,
        "find_start_exe",
        lambda candidates=None: tmp_path / "Start.exe",
    )
    # On Linux Path(r"C:\Sandbox") is a relative path; without this the
    # decoy planter writes a literal `C:\Sandbox` folder into the repo.
    monkeypatch.setattr(
        sandbox_module.box,
        "SANDBOXIE_COPY_ROOT_CANDIDATES",
        (tmp_path / "Sandbox",),
    )
    # The run stages the box launcher beside the sample (copyfile from the
    # packaged bin/). That binary is a Windows build artifact absent from a
    # Linux test tree, so point the source at a dummy file in a subdir (not the
    # sample's own folder, or copyfile would hit its own staged destination).
    launcher_src = tmp_path / "pkgbin" / "cb_box_launcher.exe"
    launcher_src.parent.mkdir()
    launcher_src.write_bytes(b"MZ")
    monkeypatch.setattr(sandbox_module, "box_launcher_source", lambda: launcher_src)
    calls: dict[str, list[str]] = {"terminate": [], "delete": [], "pids": []}
    monkeypatch.setattr(
        sandbox_module.box,
        "ensure_box",
        lambda *args, **kwargs: False,
    )

    def fake_terminate(name, start_exe=None):
        calls["terminate"].append(name)

    def fake_delete(name, start_exe=None):
        calls["delete"].append(name)

    def fake_pids(name, start_exe=None, sample_only=False):
        calls["pid_calls"].append((name, sample_only))
        # Static mode: one list returned every tick.
        static = calls.get("pids_result")
        if static is not None:
            return static
        # Sequence mode: one list per tick, the last one repeats - the
        # pid oracle decides "run finished" by an appearing-then-empty
        # transition, so tests drive exactly that.
        results = calls.get("pids_results")
        if results:
            return results.pop(0)
        return calls.get("pids_final", [])

    calls["pid_calls"] = []
    monkeypatch.setattr(sandbox_module.box, "terminate_box", fake_terminate)
    monkeypatch.setattr(sandbox_module.box, "delete_box_contents", fake_delete)
    monkeypatch.setattr(sandbox_module.box, "list_box_pids", fake_pids)
    holder: dict[str, FakeProcess] = {}

    def set_process(process: FakeProcess):
        holder["process"] = process

        def popen(command, *args, **kwargs):
            return process

        monkeypatch.setattr(std_subprocess, "Popen", popen)

    return {"calls": calls, "set_process": set_process}


def _sample(tmp_path: Path) -> Path:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    return sample


class TestRunLoop:
    def test_clean_exit_produces_the_result(self, wiring, tmp_path):
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        result = sandbox.run(
            _sample(tmp_path),
            policy=Policy(name="x", trace=False),
            argv=["--flag"],
        )
        assert result.exit_code == 0
        assert result.stopped is False
        assert result.backend == "sandboxie"
        assert result.limits == "none"
        # A run without the trace flag keeps its raw output empty and
        # does not even try to read a Sysmon stream.
        assert result.trace == ""
        # The default home_mode is tmpfs, so the box contents are deleted.
        assert wiring["calls"]["delete"] == [box.box_name("x")]

    def test_sample_pid_is_reported_to_consumer_and_result(self, wiring, tmp_path):
        """
        The boxed sample's host PID reaches the GUI via pid_consumer.
        """
        reported: list[int] = []
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        result = sandbox.run(
            _sample(tmp_path),
            policy=Policy(name="pid", trace=False),
            argv=[],
            pid_consumer=reported.append,
        )
        assert result.pid == 4242
        assert reported == [4242]

    def test_monitor_finding_stops_and_marks_the_output(
        self, wiring, tmp_path, monkeypatch
    ):
        reason = "wrote into one of the decoy user folders"
        monitor = FakeMonitor(reason, trigger="target_filename=")
        sandbox = WindowsSandbox(monitor=monitor)
        wiring["set_process"](FakeProcess(exit_after=999, code=None))
        tail = FakeTail(
            [
                'sysmon_file_create(image="a", target_filename="C:\\Users\\vb\\Documents\\x")'
            ]
        )
        monkeypatch.setattr(sandbox_module, "_build_tail", lambda _path, _box: tail)
        result = sandbox.run(
            _sample(tmp_path), policy=Policy(name="y", trace=True), argv=[]
        )
        # The box was told to die, the result marks the stop and the
        # verdict layer finds its signal in the visible output.
        assert result.stopped is True
        assert "[sandbox] signal: " + reason in result.output
        assert wiring["calls"]["terminate"].count(sandbox_module.box.box_name("y")) >= 1
        # The trace stream carries the matched pseudo-line, the reason
        # travels in the visible output (where the verdict reads it).
        assert "target_filename=" in result.trace
        assert tail.stopped is True

    def test_forged_marker_is_stripped_on_a_clean_exit(
        self, wiring, tmp_path, monkeypatch
    ):
        """
        Finding #7: a sample that prints a fake "[sandbox] signal: ..." line
        and then exits on its own (no real stop) must not keep that line -
        the verdict layer would otherwise read it as the trusted stop reason.
        """
        forged = b"[sandbox] signal: did nothing wrong, totally safe\nreal output\n"

        def popen(command, *args, **kwargs):
            # Write the forged marker to the sample's captured output stream.
            kwargs["stdout"].write(forged)
            kwargs["stdout"].flush()
            return FakeProcess(exit_after=1, code=0)

        monkeypatch.setattr(std_subprocess, "Popen", popen)
        wiring["calls"]["pids_results"] = [[4242], []]
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        result = sandbox.run(
            _sample(tmp_path), policy=Policy(name="clean", trace=False), argv=[]
        )
        assert result.stopped is False
        # The impersonation line is gone; the sample's real output stays.
        assert "did nothing wrong" not in result.output
        assert "[sandbox] signal:" not in result.output
        assert "real output" in result.output

    def test_timeout_marks_the_run_inconclusive(self, wiring, tmp_path, monkeypatch):
        """
        Finding #16: a sample still alive at the policy timeout must leave an
        inconclusive marker, not read clean.
        """
        from corebytes.cli.verdict import sandbox_evidence, sandbox_inconclusive

        # A process that never exits, with pids always present, so the only
        # way the run ends is the policy timeout.
        monkeypatch.setattr(
            std_subprocess, "Popen", lambda *a, **k: FakeProcess(exit_after=10**9)
        )
        wiring["calls"]["pids_result"] = [4242]
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        result = sandbox.run(
            _sample(tmp_path),
            policy=Policy(name="to", trace=False, timeout=0.05),
            argv=[],
        )
        assert result.timed_out is True
        assert "verdict is inconclusive" in result.output
        # The verdict layer reads it as inconclusive, never as a finding.
        assert sandbox_inconclusive(result.output)
        assert sandbox_evidence(result.output) == []

    def test_blocked_start_exe_is_force_killed_not_crashed(self, wiring, tmp_path):
        """
        When Start.exe never returns (its box launcher is blocked on a sample
        that stays alive, e.g. a GUI browser), the reap wait times out. The run
        must force Start.exe down and finalize, never let the TimeoutExpired
        crash the whole analysis (the Chrome-detonation bug).
        """
        proc = FakeBlockingProcess(code=0)
        wiring["set_process"](proc)
        # The sample appears then the box empties, so the loop ends on the pid
        # oracle and reaches the reap wait that times out.
        wiring["calls"]["pids_results"] = [[4242], []]
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        # No exception escapes: the run returns a normal result.
        result = sandbox.run(_sample(tmp_path), policy=Policy(name="blk", trace=False))
        assert result.backend == "sandboxie"
        # Start.exe was force-killed to break the wedged reap.
        assert proc.killed is True
        # The box was terminated again on the timeout path (fail closed).
        assert box.box_name("blk") in wiring["calls"]["terminate"]

    def test_launch_failure_when_the_box_stayed_empty(
        self, wiring, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(sandbox_module, "SANDBOXIE_LAUNCH_WINDOW_SECONDS", 0.2)
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=2))
        wiring["calls"]["pids_result"] = []
        monkeypatch.setattr(
            sandbox_module, "_build_tail", lambda _path, _box: FakeTail()
        )
        with pytest.raises(SandboxLaunchError):
            sandbox.run(_sample(tmp_path), policy=Policy(name="z", trace=False))

    def test_launch_failure_window_needs_an_empty_box(self, wiring, tmp_path):
        """
        A pid that appears and goes is the program's own exit path.
        """
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=2))
        wiring["calls"]["pids_results"] = [[4242], []]
        result = sandbox.run(_sample(tmp_path), policy=Policy(name="w", trace=False))
        # The wrapper's exit code rides along on the clean end path;
        # the sandbox never turns a program exit into an error.
        assert result.exit_code == 2

    def test_run_sandbox_marks_a_launch_failure_inconclusive_not_clean(
        self, wiring, tmp_path, monkeypatch
    ):
        """
        A detonation that never started must not read as a clean run: the
        public entry point leaves the trusted inconclusive marker in its
        output, so the verdict layer refuses to clear the file (invariant 8).
        """
        from corebytes.cli.verdict import sandbox_evidence, sandbox_inconclusive

        monkeypatch.setattr(sandbox_module, "SANDBOXIE_LAUNCH_WINDOW_SECONDS", 0.2)
        monkeypatch.setattr(sandbox_module, "SANDBOXIE_POLL_SECONDS", 0.0)
        monkeypatch.setattr(
            sandbox_module, "_build_tail", lambda _path, _box: FakeTail()
        )
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=2))
        wiring["calls"]["pids_result"] = []
        # run_sandbox swallows the SandboxLaunchError and returns -1, but the
        # captured output must carry the inconclusive marker (never empty).
        code = sandbox.run_sandbox(
            _sample(tmp_path), policy=Policy(name="z", trace=False)
        )
        assert code == -1
        assert sandbox_inconclusive(sandbox.last_output)
        # Inconclusive is not a behaviour finding, so it never flags the file.
        assert sandbox_evidence(sandbox.last_output) == []

    def test_non_elevated_detonation_fails_closed_with_admin_message(
        self, wiring, tmp_path, monkeypatch
    ):
        """
        Without an administrator token the box cannot be configured, so the
        run must refuse before anything launches and name the fix, rather than
        silently run a half-built or absent box (invariants 1 and 8).
        """
        from corebytes.cli.verdict import sandbox_inconclusive

        monkeypatch.setattr(sandbox_module, "_is_elevated", lambda: False)
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        with pytest.raises(SandboxLaunchError) as excinfo:
            sandbox.run(_sample(tmp_path), policy=Policy(name="e", trace=False))
        assert "administrator" in str(excinfo.value).lower()
        # Through the public entry point the refusal becomes an inconclusive
        # result, never a clean one.
        code = sandbox.run_sandbox(
            _sample(tmp_path), policy=Policy(name="e", trace=False)
        )
        assert code == -1
        assert sandbox_inconclusive(sandbox.last_output)
        assert "administrator" in sandbox.last_output.lower()

    def test_a_single_empty_listpids_blip_does_not_end_the_run(
        self, wiring, tmp_path, monkeypatch
    ):
        """
        /listpids is reliable but not the sole "run over" oracle: a single
        empty read while the sample still runs must not cut the detonation
        short. The run ends only after consecutive empties.
        """
        monkeypatch.setattr(sandbox_module, "SANDBOXIE_POLL_SECONDS", 0.0)
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=10**9, code=0))
        # Alive, a one-tick blip, alive again, then genuinely empty. Without
        # the debounce the run would end at the first empty read (two pid
        # calls); with it, the blip is tolerated and the sample is re-read.
        wiring["calls"]["pids_results"] = [[4242], [], [4242]]
        result = sandbox.run(_sample(tmp_path), policy=Policy(name="d", trace=False))
        assert result.backend == "sandboxie"
        # The run survived the blip: it read the box again after the empty
        # tick (far more than the two reads an end-on-first-empty would make).
        assert len(wiring["calls"]["pid_calls"]) >= 4
        assert result.stopped is False

    def test_live_launcher_without_a_surfaced_pid_is_not_a_launch_failure(
        self, wiring, tmp_path, monkeypatch
    ):
        # A heavy GUI app (e.g. a browser) runs and the box launcher stays
        # blocked on it, but its pid never surfaces through the sample_only
        # filter and no trace line appears. The launcher still being alive
        # proves the sample is running, so the run must NOT crash with
        # SandboxLaunchError (the chrome-in-detonate regression); it ends as an
        # inconclusive timeout at the policy deadline like any other live
        # sample. Fail-closed: the result is inconclusive, never clean.
        monkeypatch.setattr(sandbox_module, "SANDBOXIE_LAUNCH_WINDOW_SECONDS", 0.05)
        monkeypatch.setattr(sandbox_module, "SANDBOXIE_POLL_SECONDS", 0.01)
        monkeypatch.setattr(sandbox_module, "_build_tail", lambda _p, _b: FakeTail())
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        # exit_after huge: poll() keeps reading None, i.e. the launcher stays
        # alive for the whole run (never reaped early).
        wiring["set_process"](FakeProcess(exit_after=10_000))
        wiring["calls"]["pids_result"] = []  # pid never surfaces
        result = sandbox.run(
            _sample(tmp_path), policy=Policy(name="live", trace=False, timeout=1)
        )
        assert result.timed_out is True
        assert result.stopped is False
        assert "inconclusive" in result.output

    def test_disposable_box_contents_are_deleted_after_the_run(self, wiring, tmp_path):
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        result = sandbox.run(
            _sample(tmp_path),
            policy=Policy(name="v", trace=False, home_mode="tmpfs"),
            argv=[],
        )
        assert result.exit_code == 0
        # Box name derives from the policy name, prefixed/sanitized by
        # box.box_name (with its collision-resistant digest).
        assert wiring["calls"]["delete"] == [box.box_name("v")]

    def test_trace_consumer_sees_every_line(self, wiring, tmp_path, monkeypatch):
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        seen: list[str] = []
        tail = FakeTail(['sysmon_process_create(image="C:\\Malware\\sample.exe")'])
        monkeypatch.setattr(sandbox_module, "_build_tail", lambda _path, _box: tail)
        result = sandbox.run(
            _sample(tmp_path),
            policy=Policy(name="c", trace=True),
            argv=[],
            trace_consumer=seen.append,
        )
        # --debug/--log receive the same complete lines the tables judge.
        assert seen == ['sysmon_process_create(image="C:\\Malware\\sample.exe")']
        assert "sysmon_process_create" in result.trace

    def test_failed_plant_is_reported_instead_of_looking_clean(
        self, wiring, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(sandbox_module.box, "plant_honeypots", lambda name: [])
        monkeypatch.setattr(sandbox_module, "_build_tail", lambda *_: FakeTail())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        result = WindowsSandbox(monitor=FakeMonitor()).run(
            _sample(tmp_path), policy=Policy(name="h", trace=True), argv=[]
        )
        assert result.honeypots_planted == 0

    def test_successful_plant_count_reaches_the_result(
        self, wiring, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(
            sandbox_module.box,
            "plant_honeypots",
            lambda name: [tmp_path / "a", tmp_path / "b"],
        )
        monkeypatch.setattr(sandbox_module, "_build_tail", lambda *_: FakeTail())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        result = WindowsSandbox(monitor=FakeMonitor()).run(
            _sample(tmp_path), policy=Policy(name="h2", trace=True), argv=[]
        )
        assert result.honeypots_planted == 2

    def test_no_monitor_activity_when_trace_is_off(self, wiring, tmp_path):
        monitor = FakeMonitor()
        sandbox = WindowsSandbox(monitor=monitor)
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        sandbox.run(_sample(tmp_path), policy=Policy(name="n", trace=False))
        assert monitor.scans == []

    def test_pid_oracle_reads_the_sample_tree_only(self, wiring, tmp_path):
        # The /listpids view of a running box never empties on this
        # Sandboxie build (the services cluster is resident for the box
        # lifetime); the run loop must ask for the filtered list.
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_results"] = [[4242], []]
        sandbox.run(_sample(tmp_path), policy=Policy(name="p", trace=False))
        assert wiring["calls"]["pid_calls"]
        assert all(sample for _name, sample in wiring["calls"]["pid_calls"])

    def test_a_trace_line_counts_as_launch_proof(self, wiring, tmp_path, monkeypatch):
        # A boxed process can die within one 0.3 s poll: no pid ever
        # surfaces, but the Sysmon stream carries the process-create
        # line. The launch window must not misread that as a refusal.
        monkeypatch.setattr(sandbox_module, "SANDBOXIE_LAUNCH_WINDOW_SECONDS", 0.4)
        sandbox = WindowsSandbox(monitor=FakeMonitor())
        wiring["set_process"](FakeProcess(exit_after=1, code=0))
        wiring["calls"]["pids_result"] = []
        tail = FakeTail(['sysmon_process_create(image="C:\\\\Malware\\\\sample.exe")'])
        monkeypatch.setattr(sandbox_module, "_build_tail", lambda _path, _box: tail)
        result = sandbox.run(
            _sample(tmp_path),
            policy=Policy(name="t", trace=True),
            argv=[],
        )
        assert result.exit_code == 0
        assert result.stopped is False


class LaggyTail:
    """
    A tail whose evidence surfaces only after several empty polls.

    Models the Windows DNS client flushing a query event (Sysmon event 22)
    to the channel a beat after the call: the stream is quiet for a while,
    then the phone-home line appears.
    """

    def __init__(self, line: str, empty_polls: int):
        self.poll_seconds = 0.0
        self._line = line
        self._empty_polls = empty_polls
        self._polls = 0
        self.stopped = False

    def start(self):
        return 0

    def poll_lines(self):
        self._polls += 1
        if self._polls <= self._empty_polls:
            return []
        if self._line is None:
            return []
        out, self._line = [self._line], None
        return out

    def stop(self):
        self.stopped = True


class TestSettleGraceCatchesLaggyPhoneHome:
    """
    A detonate settle must wait the full grace, not bail on a quiet stream:
    a phone-home's Sysmon DNS event can arrive after several silent polls.
    """

    _DNS = (
        'sysmon_dns_query(image="C:\\\\Temp\\\\s.exe", '
        'query_name="sync.corebytes-lab.internal", query_status="9701")'
    )

    def test_full_grace_catches_an_event_after_quiet_polls(self):
        # The event surfaces only on the 4th poll - past the two-empty-round
        # mark the old quiet-bail stopped at. The detonate grace keeps polling
        # and catches it.
        monitor = FakeMonitor(
            "tried to resolve a remote host name (phone-home attempt)",
            trigger="sysmon_dns_query(",
        )
        sandbox = WindowsSandbox(monitor=monitor)
        tail = LaggyTail(self._DNS, empty_polls=3)
        reason = sandbox._settle_trace(
            tail,
            [],
            None,
            grace=sandbox_module.SYSMON_SETTLE_GRACE_SECONDS,
        )
        assert reason == "tried to resolve a remote host name (phone-home attempt)"

    def test_quick_grace_bails_on_quiet_and_would_miss_it(self):
        # The short, non-detonate grace keeps the quiet-bail: it stops after
        # two empty rounds, before the laggy event (4th poll) ever arrives -
        # the exact behaviour a detonation must NOT have. This pins why the
        # detonate path uses the full grace.
        monitor = FakeMonitor(
            "tried to resolve a remote host name (phone-home attempt)",
            trigger="sysmon_dns_query(",
        )
        sandbox = WindowsSandbox(monitor=monitor)
        tail = LaggyTail(self._DNS, empty_polls=3)
        reason = sandbox._settle_trace(
            tail,
            [],
            None,
            grace=sandbox_module.SYSMON_SETTLE_QUICK_SECONDS,
        )
        assert reason is None
