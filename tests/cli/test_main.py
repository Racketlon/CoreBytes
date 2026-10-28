"""
Tests for the CLI entry point.

main() only parses arguments, applies the human gate, resolves the file
and hands over to the pipeline. Every collaborator is replaced with a
recorder so the tests assert the wiring and the exit codes.
"""

import pytest

import corebytes.cli.main as main
from corebytes.cli.main import main as run_main

_UNSET = object()


class Recorder:
    """A callable that records its arguments and returns a fixed value."""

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
    """Installs recorder stand-ins for every collaborator of main()."""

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
    """Tests for the main() entry point."""

    def test_happy_path_hands_over_to_pipeline(self, capture, monkeypatch, tmp_path):
        """A valid, compatible file is passed to the pipeline."""
        target = _real_file(tmp_path)
        harness = Harness(monkeypatch, _args(), target)
        capture(main)

        run_main()

        assert harness.human_gate.calls == []
        (args, path), _ = harness.run_pipeline.calls[0]
        assert args.file == "sample.bin"
        assert path == target

    def test_show_policy_only_prints_the_policy(self, capture, monkeypatch, tmp_path):
        """--show-policy prints the policy and never runs analysis."""
        show_policy = Recorder(None)
        monkeypatch.setattr(main, "show_policy", show_policy)
        harness = Harness(monkeypatch, _args(show_policy=True), _real_file(tmp_path))
        capture(main)

        run_main()

        assert show_policy.calls and harness.run_pipeline.calls == []

    def test_missing_file_exits(self, capture, monkeypatch):
        """A file that does not exist exits with status 1."""
        from pathlib import Path

        harness = Harness(monkeypatch, _args(), Path("/no/such/file"))
        capture(main)
        with pytest.raises(SystemExit) as exc:
            run_main()
        assert exc.value.code == 1
        assert "File not found" in harness.show_error.calls[0][0][0]

    def test_directory_is_not_a_regular_file(self, capture, monkeypatch, tmp_path):
        """A directory is rejected with a distinct message."""
        harness = Harness(monkeypatch, _args(), tmp_path)
        capture(main)
        with pytest.raises(SystemExit) as exc:
            run_main()
        assert exc.value.code == 1
        assert "Not a regular file" in harness.show_error.calls[0][0][0]

    def test_unresolvable_launcher_exits(self, capture, monkeypatch, tmp_path):
        """A launcher whose target is missing exits with status 1."""
        target = _real_file(tmp_path)
        harness = Harness(monkeypatch, _args(), target, resolved=None)
        capture(main)
        with pytest.raises(SystemExit) as exc:
            run_main()
        assert exc.value.code == 1
        assert harness.run_pipeline.calls == []

    def test_os_mismatch_exits(self, capture, monkeypatch, tmp_path):
        """An incompatible file exits before the pipeline runs."""
        target = _real_file(tmp_path)
        harness = Harness(monkeypatch, _args(), target, os_ok=False)
        capture(main)
        with pytest.raises(SystemExit) as exc:
            run_main()
        assert exc.value.code == 1
        assert harness.run_pipeline.calls == []

    def test_human_gate_runs_when_stage_skipped(self, capture, monkeypatch, tmp_path):
        """--no-vt triggers the human verification gate."""
        harness = Harness(monkeypatch, _args(no_vt=True), _real_file(tmp_path))
        capture(main)
        run_main()
        assert len(harness.human_gate.calls) == 1

    def test_human_gate_not_run_by_default(self, capture, monkeypatch, tmp_path):
        """A normal run needs no human verification."""
        harness = Harness(monkeypatch, _args(), _real_file(tmp_path))
        capture(main)
        run_main()
        assert harness.human_gate.calls == []
