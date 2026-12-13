"""
Tests for the background worker's meta registry and status mapping.
The worker owns two registries while the CLI is gone: run.log (the
evidence stream) and meta.json (the state `corebytes ps` shows). These
tests cover the pure pieces - the atomic meta writer, the result-to-
status mapping and the monitor-reason extraction - without spawning a
real sandbox.
"""

import json
from types import SimpleNamespace

import pytest

from corebytes.config.configs import SANDBOX_INSTANCE_META_NAME
from corebytes.sandbox.background import (
    app_folder,
    build_worker_parser,
    is_corebytes_worker,
    exit_summary,
    meta_path,
    pid_alive,
    status_of,
    stop_reason,
    write_meta,
)
from corebytes.sandbox.linux.sandbox import SandboxResult


class TestInstanceRegistryGuards:
    """
    CLI-supplied names and PIDs must not become arbitrary targets.
    """

    def test_app_folder_stays_inside_the_registry(self, tmp_path):
        assert app_folder("sample.elf", tmp_path) == tmp_path / "sample.elf"
        for name in ("../evil", "../../etc", "..", "/tmp/evil", "a/b"):
            assert app_folder(name, tmp_path) is None

    def test_worker_identity_is_checked(self, monkeypatch):
        monkeypatch.setattr(
            "corebytes.sandbox.background.os.name", "posix", raising=False
        )

        def fake_path(_path):
            return SimpleNamespace(read_bytes=lambda: b"/usr/bin/evil\x00")

        monkeypatch.setattr("corebytes.sandbox.background.Path", fake_path)
        assert is_corebytes_worker(4242) is False

        def fake_worker_path(_path):
            return SimpleNamespace(
                read_bytes=lambda: b"python -m corebytes.sandbox.background\x00"
            )

        monkeypatch.setattr("corebytes.sandbox.background.Path", fake_worker_path)
        assert is_corebytes_worker(4242) is True

    def test_worker_refuses_a_blocked_sample(self, tmp_path, monkeypatch):
        """
        Finding #11: the detached worker is a non-interactive entry point, so
        it must enforce the standing block itself. A file whose bytes carry a
        malicious verdict is refused before the sandbox is ever built.
        """
        from corebytes.core import analysis_cache as ac
        from corebytes.sandbox.background import run_worker

        sample = tmp_path / "service_sync"
        sample.write_bytes(b"a sample already identified as malicious\n")
        digest, _ = ac.hash_file(sample)

        store = ac.AnalysisCache(tmp_path / "cache.json")
        store.put(digest, {"blocked": True, "file": sample.name, "sandbox": ["hit"]})
        monkeypatch.setattr(ac, "AnalysisCache", lambda *a, **k: store)

        def _no_detonation(*_a, **_k):
            raise AssertionError("a blocked sample reached the sandbox")

        monkeypatch.setattr("corebytes.sandbox.background.LinuxSandbox", _no_detonation)

        meta = tmp_path / "meta.json"
        rc = run_worker(
            [
                "--file",
                str(sample),
                "--log",
                str(tmp_path / "run.log"),
                "--log-mode",
                "o",
                "--meta",
                str(meta),
                "--",
            ]
        )

        assert rc == 1
        assert json.loads(meta.read_text())["status"] == "refused"


class TestMetaRegistry:
    """
    The meta.json registry the worker maintains and ps reads.
    """

    def test_meta_path_lives_in_the_app_folder(self):
        """
        The registry entry sits next to the logs, keyed by the file.
        """
        assert meta_path("sample.elf").name == SANDBOX_INSTANCE_META_NAME
        assert meta_path("sample.elf").parent.name == "sample.elf"

    def test_write_meta_is_atomic_and_readable(self, tmp_path):
        """
        The tmp-plus-replace write leaves a parseable final file only.
        """
        target = tmp_path / "app" / SANDBOX_INSTANCE_META_NAME
        write_meta(target, {"status": "running", "pid": 4242})
        meta = json.loads(target.read_text())
        assert meta["status"] == "running"
        assert meta["pid"] == 4242
        assert not target.with_suffix(".json.tmp").exists()

    def test_write_meta_overwrites_previous_state(self, tmp_path):
        """
        Each worker update replaces the whole entry, no merging.
        """
        target = tmp_path / "app" / SANDBOX_INSTANCE_META_NAME
        write_meta(target, {"status": "starting"})
        write_meta(target, {"status": "completed", "exit_code": 0})
        meta = json.loads(target.read_text())
        assert "pid" not in meta

    def test_app_folder_is_created_implicitly(self, tmp_path):
        """
        The worker may write before any folder exists on disk.
        """
        target = tmp_path / "deep" / "app" / SANDBOX_INSTANCE_META_NAME
        write_meta(target, {"status": "starting"})
        assert target.exists()


class TestStatusMapping:
    """
    The SandboxResult determines the lifecycle state ps displays.
    """

    def _result(self, **overrides):
        base = {
            "exit_code": 0,
            "timed_out": False,
            "duration_seconds": 1.5,
            "backend": "bwrap",
            "output": "",
        }
        base.update(overrides)
        return SandboxResult(**base)

    def test_clean_exit_maps_to_completed(self):
        """
        Exit 0 without a stop is a normal, clean run.
        """
        assert status_of(self._result()) == "completed"

    def test_nonzero_exit_maps_to_failed(self):
        """
        The sample crashed or exited with its own error code.
        """
        assert status_of(self._result(exit_code=3)) == "failed"

    def test_monitor_stop_wins_over_the_exit_code(self):
        """
        A monitor-stopped run is a stop, not its -9 exit code.
        """
        assert status_of(self._result(exit_code=-9, stopped=True)) == "stopped"

    def test_timeout_maps_to_timedout(self):
        """
        The policy timeout ending the run is reported as timedout.
        """
        assert status_of(self._result(exit_code=-9, timed_out=True)) == "timedout"


class TestStopReason:
    """
    The monitor's reason rides in the output and lands in meta.
    """

    def test_signal_line_is_extracted_verbatim(self):
        """
        The reason text after the [sandbox] signal prefix survives.
        """
        result = SandboxResult(
            exit_code=-9,
            timed_out=False,
            duration_seconds=1.0,
            backend="bwrap",
            stopped=True,
            output="hi\n[sandbox] signal: the sample renamed Documents/taxes.docx\n",
        )
        assert stop_reason(result) == "the sample renamed Documents/taxes.docx"

    def test_normal_run_has_no_reason(self):
        """
        Without a monitor stop there is nothing to report.
        """
        result = SandboxResult(
            exit_code=0,
            timed_out=False,
            duration_seconds=1.0,
            backend="bwrap",
            output="hello\n",
        )
        assert stop_reason(result) is None


class TestExitSummary:
    """
    Signal-shaped exit codes become named reasons for the ps table.
    """

    def test_group_kill_maps_to_the_signal_name(self):
        """
        A -15 (the monitor's or the timeout's group kill) reads TERM.
        """
        assert exit_summary(-15) == "killed by signal 15 (TERM)"
        assert exit_summary(-9) == "killed by signal 9 (KILL)"

    def test_shell_convention_codes_map_too(self):
        """
        Exit 159 is the transcript's way of reporting a seccomp death.
        128 + 31 is SIGSYS: the denylist caught the syscall.
        """
        assert exit_summary(159) == "crashed by signal 31 (SYS)"
        assert exit_summary(143) == "crashed by signal 15 (TERM)"

    def test_plain_codes_and_none_report_nothing(self):
        """
        Real exit codes are printed as-is; None has nothing to say.
        """
        assert exit_summary(0) is None
        assert exit_summary(1) is None
        assert exit_summary(None) is None


class TestWorkerArguments:
    """
    The worker has its own strictly validated argument set.
    """

    def test_required_paths_are_enforced(self, capsys):
        """
        A worker spawn without --file/--log/--log-mode/--meta fails.
        """
        with pytest.raises(SystemExit):
            build_worker_parser().parse_args([])
        assert "--file" in capsys.readouterr().err

    def test_log_mode_is_limited_to_open_letters(self, capsys):
        """
        Only overwrite and append are valid open modes.
        """
        argv = [
            "--file",
            "/tmp/x.elf",
            "--log",
            "/tmp/run.log",
            "--meta",
            "/tmp/meta.json",
            "--log-mode",
            "x",
        ]
        with pytest.raises(SystemExit):
            build_worker_parser().parse_args(argv)

    def test_remainder_tail_passes_the_sample_arguments(self):
        """
        Everything after -- belongs to the sample itself.
        The parser returns the raw remainder (the -- marker included);
        run_worker strips that marker when it builds the sample argv.
        """
        argv = [
            "--file",
            "/tmp/x.elf",
            "--log",
            "/tmp/run.log",
            "--meta",
            "/tmp/meta.json",
            "--log-mode",
            "a",
            "--",
            "serve",
            "--port",
            "8080",
        ]
        args = build_worker_parser().parse_args(argv)
        assert args.sample_args == ["--", "serve", "--port", "8080"]


class TestWindowsPidLiveness:
    """
    tasklist returns 0 for an empty filter; the rows decide liveness.
    """

    @pytest.mark.parametrize("os_name", ["nt"])
    def test_windows_dead_pid_is_not_alive(self, monkeypatch, os_name):
        monkeypatch.setattr("corebytes.sandbox.background.os.name", os_name)
        # Avoid real Windows STARTUPINFO on the test host.
        monkeypatch.setattr("corebytes.sandbox.background.hidden_kwargs", lambda: {})
        monkeypatch.setattr(
            "corebytes.sandbox.background.subprocess.run",
            lambda *a, **k: SimpleNamespace(
                returncode=0,
                stdout="INFO: No tasks are running which match the specified criteria.\n",
            ),
        )
        assert pid_alive(12345) is False

    @pytest.mark.parametrize("os_name", ["nt"])
    def test_windows_live_pid_is_alive(self, monkeypatch, os_name):
        monkeypatch.setattr("corebytes.sandbox.background.os.name", os_name)
        # Avoid real Windows STARTUPINFO on the test host.
        monkeypatch.setattr("corebytes.sandbox.background.hidden_kwargs", lambda: {})
        monkeypatch.setattr(
            "corebytes.sandbox.background.subprocess.run",
            lambda *a, **k: SimpleNamespace(
                returncode=0, stdout='"chrome.exe","12345","Console","1","100 K"\n'
            ),
        )
        assert pid_alive(12345) is True
