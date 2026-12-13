"""
Tests for the CLI entry point.
main() only parses arguments, applies the human gate, resolves the file
and hands over to the pipeline. Every collaborator is replaced with a
recorder so the tests assert the wiring and the exit codes.
"""

import json
import signal
import sys

import pytest

import corebytes.cli.main as main
from corebytes.config.constants import WORKER_ENV
from corebytes.cli.main import main as run_main

_UNSET = object()


class Recorder:
    """
    A callable that records its arguments and returns a fixed value.
    """

    def __init__(self, value=None):
        self.value = value
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.value


def _args(**overrides):
    base = {
        "file": "sample.bin",
        "no_vt": False,
        "no_ha": False,
        "policy": False,
        "show_policy": False,
    }
    base.update(overrides)
    return type("Args", (), base)()


class Harness:
    """
    Installs recorder stand-ins for every collaborator of main().
    """

    def __init__(self, monkeypatch, args, path, resolved=_UNSET, os_ok=True):
        self.parse_args = Recorder(args)
        self.human_gate = Recorder(None)
        self.welcome = Recorder(None)
        self.get_file_path = Recorder(path)
        self.follow_launcher = Recorder(path if resolved is _UNSET else resolved)
        self.check_os = Recorder(os_ok)
        self.run_pipeline = Recorder(None)
        self.show_error = Recorder(None)
        for name in (
            "parse_args",
            "human_gate",
            "welcome",
            "get_file_path",
            "follow_launcher",
            "check_os",
            "run_pipeline",
            "show_error",
        ):
            monkeypatch.setattr(main, name, getattr(self, name))


def _real_file(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"MZ")
    return target


class TestMain:
    """
    Tests for the main() entry point.
    """

    def test_worker_env_dispatches_before_argparse(self, monkeypatch):
        """
        The frozen worker dispatch is an env var, never a CLI argument.
        """
        monkeypatch.setenv(WORKER_ENV, "1")
        monkeypatch.setattr(sys, "argv", ["corebytes", "--file", "sample.bin"])
        seen = []

        def fake_worker(argv):
            seen.append(argv)
            return 0

        monkeypatch.setattr("corebytes.sandbox.background.run_worker", fake_worker)
        parse_args = Recorder(_args())
        monkeypatch.setattr(main, "parse_args", parse_args)

        with pytest.raises(SystemExit) as exc:
            run_main()

        assert exc.value.code == 0
        assert seen == [["--file", "sample.bin"]]
        assert parse_args.calls == []

    def test_happy_path_hands_over_to_pipeline(self, capture, monkeypatch, tmp_path):
        """
        A valid, compatible file is passed to the pipeline.
        """
        target = _real_file(tmp_path)
        harness = Harness(monkeypatch, _args(), target)
        capture(main)

        run_main()

        assert harness.human_gate.calls == []
        (args, path, can_detonate), _ = harness.run_pipeline.calls[0]
        assert args.file == "sample.bin"
        assert path == target
        # A compatible file can be detonated on this host.
        assert can_detonate is True

    def test_show_policy_only_prints_the_policy(self, capture, monkeypatch, tmp_path):
        """
        --show-policy prints the policy and never runs analysis.
        """
        show_policy = Recorder(None)
        monkeypatch.setattr(main, "show_policy", show_policy)
        harness = Harness(monkeypatch, _args(show_policy=True), _real_file(tmp_path))
        capture(main)

        run_main()

        assert show_policy.calls and harness.run_pipeline.calls == []

    def test_missing_file_exits(self, capture, monkeypatch):
        """
        A file that does not exist exits with status 1.
        """
        from pathlib import Path

        harness = Harness(monkeypatch, _args(), Path("/no/such/file"))
        capture(main)
        with pytest.raises(SystemExit) as exc:
            run_main()
        assert exc.value.code == 1
        assert "File not found" in harness.show_error.calls[0][0][0]

    def test_directory_is_not_a_regular_file(self, capture, monkeypatch, tmp_path):
        """
        A directory is rejected with a distinct message.
        """
        harness = Harness(monkeypatch, _args(), tmp_path)
        capture(main)
        with pytest.raises(SystemExit) as exc:
            run_main()
        assert exc.value.code == 1
        assert "Not a regular file" in harness.show_error.calls[0][0][0]

    def test_unresolvable_launcher_exits(self, capture, monkeypatch, tmp_path):
        """
        A launcher whose target is missing exits with status 1.
        """
        target = _real_file(tmp_path)
        harness = Harness(monkeypatch, _args(), target, resolved=None)
        capture(main)
        with pytest.raises(SystemExit) as exc:
            run_main()
        assert exc.value.code == 1
        assert harness.run_pipeline.calls == []

    def test_os_mismatch_analyses_without_detonation(
        self, capture, monkeypatch, tmp_path
    ):
        """
        An incompatible file is no longer aborted. It is handed to the pipeline
        for static analysis with detonation disabled (``can_detonate`` False),
        so documents and foreign-OS binaries are still inspected.
        """
        target = _real_file(tmp_path)
        harness = Harness(monkeypatch, _args(), target, os_ok=False)
        capture(main)
        run_main()
        assert len(harness.run_pipeline.calls) == 1
        (_args_passed, path, can_detonate), _ = harness.run_pipeline.calls[0]
        assert path == target
        assert can_detonate is False

    def test_human_gate_runs_when_stage_skipped(self, capture, monkeypatch, tmp_path):
        """
        --no-vt triggers the human verification gate.
        """
        harness = Harness(monkeypatch, _args(no_vt=True), _real_file(tmp_path))
        capture(main)
        run_main()
        assert len(harness.human_gate.calls) == 1

    def test_human_gate_not_run_by_default(self, capture, monkeypatch, tmp_path):
        """
        A normal run needs no human verification.
        """
        harness = Harness(monkeypatch, _args(), _real_file(tmp_path))
        capture(main)
        run_main()
        assert harness.human_gate.calls == []


class TestKillGuards:
    """
    --kill must not be a confused deputy for a planted meta.json.
    """

    def _meta(self, root, name, pid):
        folder = root / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "meta.json").write_text(json.dumps({"pid": pid, "status": "running"}))
        return folder

    def test_name_must_stay_inside_the_registry(self, monkeypatch, tmp_path, capsys):
        apps = tmp_path / "apps"
        outside = self._meta(tmp_path, "outside", 4242)
        assert outside.parent == tmp_path
        monkeypatch.setattr(main, "APPS_DIR", apps)
        sent = []
        monkeypatch.setattr(main.os, "kill", lambda pid, sig: sent.append((pid, sig)))
        assert main.kill_instance("../outside") == 1
        assert sent == []
        assert "Invalid background instance name" in capsys.readouterr().out

    def test_foreign_pid_is_refused(self, monkeypatch, tmp_path, capsys):
        apps = tmp_path / "apps"
        self._meta(apps, "evil", 4242)
        monkeypatch.setattr(main, "APPS_DIR", apps)
        monkeypatch.setattr(main, "pid_alive", lambda pid: True)
        monkeypatch.setattr(main, "is_corebytes_worker", lambda pid: False)
        sent = []
        monkeypatch.setattr(main.os, "kill", lambda pid, sig: sent.append((pid, sig)))
        assert main.kill_instance("evil") == 1
        assert sent == []
        assert "does not belong to a CoreBytes worker" in capsys.readouterr().out

    def test_worker_gets_term_then_kill(self, monkeypatch, tmp_path):
        apps = tmp_path / "apps"
        self._meta(apps, "good", 4242)
        monkeypatch.setattr(main, "APPS_DIR", apps)
        monkeypatch.setattr(main, "pid_alive", lambda pid: True)
        monkeypatch.setattr(main, "is_corebytes_worker", lambda pid: True)
        monkeypatch.setattr(main.time, "sleep", lambda _seconds: None)
        sent = []
        monkeypatch.setattr(main.os, "kill", lambda pid, sig: sent.append((pid, sig)))
        assert main.kill_instance("good") == 0
        assert sent == [(4242, signal.SIGTERM), (4242, signal.SIGKILL)]
