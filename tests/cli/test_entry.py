"""
Tests for the CoreBytes executable mode dispatch (``corebytes.cli.entry``).

The dispatcher is deliberately thin: it honours the sandbox worker re-exec
first, then routes an explicit mode keyword (``gui``/``daemon``/``helper``/
``run``), and otherwise hands over to the classic analysis CLI. These tests
pin that wiring and, above all, the fail-closed contract: the unimplemented
modes refuse with a non-zero exit (CLAUDE.md invariants 2 and 8), and nothing
here runs a sample or acts as root. Every collaborator is replaced with a
recorder so no heavy module is actually imported.
"""

import sys

import pytest

import corebytes.cli.entry as entry
from corebytes.config.constants import WORKER_ENV


class TestWorkerPrecedence:
    """The sandbox worker re-exec must win before any mode parsing."""

    def test_worker_env_dispatches_before_mode(self, monkeypatch):
        """
        With WORKER_ENV set, the worker runs even if argv[1] looks like a mode.
        """
        monkeypatch.setenv(WORKER_ENV, "1")
        # argv[1] is a real mode keyword: the worker check must still win, so a
        # worker is never mistaken for a GUI/helper launch.
        monkeypatch.setattr(sys, "argv", ["corebytes", "gui", "--file", "x"])
        seen = []
        monkeypatch.setattr(
            "corebytes.sandbox.background.run_worker",
            lambda argv: seen.append(argv) or 0,
        )

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == 0
        # The worker receives everything after argv[0], mode keyword included.
        assert seen == [["gui", "--file", "x"]]


class _FakeStream:
    """A stdio stand-in that records a reconfigure(encoding=...) call."""

    def __init__(self) -> None:
        self.reconfigured: dict | None = None

    def reconfigure(self, **kwargs) -> None:
        self.reconfigured = kwargs


class TestForceUtf8Stdio:
    """
    _force_utf8_stdio makes Windows stdio UTF-8 so a cp1252 console/redirect
    cannot crash the banner mid-analysis, and is a no-op everywhere else.
    """

    def test_reconfigures_on_windows(self, monkeypatch):
        monkeypatch.setattr(sys, "platform", "win32")
        out, err = _FakeStream(), _FakeStream()
        monkeypatch.setattr(sys, "stdout", out)
        monkeypatch.setattr(sys, "stderr", err)
        entry._force_utf8_stdio()
        assert out.reconfigured == {"encoding": "utf-8", "errors": "replace"}
        assert err.reconfigured == {"encoding": "utf-8", "errors": "replace"}

    def test_noop_off_windows(self, monkeypatch):
        monkeypatch.setattr(sys, "platform", "linux")
        out = _FakeStream()
        monkeypatch.setattr(sys, "stdout", out)
        entry._force_utf8_stdio()
        assert out.reconfigured is None

    def test_never_raises_when_stream_refuses(self, monkeypatch):
        monkeypatch.setattr(sys, "platform", "win32")

        class Stubborn:
            def reconfigure(self, **kwargs):
                raise ValueError("cannot reconfigure a detached stream")

        monkeypatch.setattr(sys, "stdout", Stubborn())
        monkeypatch.setattr(sys, "stderr", Stubborn())
        entry._force_utf8_stdio()  # must not raise


class TestFailClosedStubs:
    """helper is not implemented and must refuse non-zero."""

    @pytest.mark.parametrize("mode", ["helper"])
    def test_stub_mode_exits_nonzero(self, monkeypatch, capsys, mode):
        """
        An unimplemented mode refuses with the fail-closed exit status.
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", mode])

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == entry._EXIT_UNIMPLEMENTED
        assert exc.value.code != 0  # never mistakable for success
        err = capsys.readouterr().err
        assert f"corebytes {mode}: not available" in err

    def test_helper_does_not_import_heavy_modules(self, monkeypatch):
        """
        The helper path must reach its refusal without importing the pipeline
        or the GUI (invariant 11: the privileged path stays minimal).
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", "helper"])
        # If the helper branch tried to import these, this would blow up loudly
        # instead of silently pulling them in.
        monkeypatch.setitem(sys.modules, "corebytes.cli.pipeline", None)
        monkeypatch.setitem(sys.modules, "corebytes.gui.main", None)

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == entry._EXIT_UNIMPLEMENTED


class TestDaemonMode:
    """``corebytes daemon`` launches the unprivileged triage service."""

    def test_daemon_dispatches_to_the_service(self, monkeypatch):
        """
        daemon mode hands the post-keyword argv to ``corebytes.daemon.run`` and
        exits with its return code (the service is stubbed so the test does not
        start the real watch loop).
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", "daemon", "--foo"])

        calls: dict[str, list[str]] = {}

        def fake_run(argv: list[str]) -> int:
            calls["argv"] = argv
            return 0

        monkeypatch.setattr("corebytes.daemon.run", fake_run)

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == 0
        assert calls["argv"] == ["--foo"]


class TestRunMode:
    """``corebytes run`` dispatches to the app-box launcher."""

    def test_run_dispatches_to_the_launcher(self, monkeypatch):
        """
        run mode hands the post-keyword argv to the launcher's run_cli and
        exits with its return code (the launcher is stubbed so no app starts).
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", "run", "--profile", "demo"])

        calls: dict[str, list[str]] = {}

        def fake_run_cli(argv: list[str]) -> int:
            calls["argv"] = argv
            return 0

        monkeypatch.setattr("corebytes.appbox.launcher.run_cli", fake_run_cli)

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == 0
        assert calls["argv"] == ["--profile", "demo"]


class TestSettingsMode:
    """``corebytes settings`` dispatches to the settings CLI view."""

    def test_settings_dispatches_to_the_settings_cli(self, monkeypatch):
        """
        settings mode hands the post-keyword argv to the settings CLI's run_cli
        and exits with its return code.
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(
            sys, "argv", ["corebytes", "settings", "set", "entropy_threshold", "6"]
        )

        calls: dict[str, list[str]] = {}

        def fake_run_cli(argv: list[str]) -> int:
            calls["argv"] = argv
            return 0

        monkeypatch.setattr("corebytes.cli.settings_cli.run_cli", fake_run_cli)

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == 0
        assert calls["argv"] == ["set", "entropy_threshold", "6"]


class TestGuiMode:
    """``corebytes gui`` launches the real desktop shell, lazily."""

    def test_gui_calls_main_app(self, monkeypatch):
        """
        The gui mode imports and calls the GUI entry point, then exits 0.
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", "gui"])
        called = []
        # Stand in for the PySide6 shell so no Qt loop starts.
        fake_gui = type(sys)("corebytes.gui.main")
        fake_gui.main_app = lambda: called.append(True)
        monkeypatch.setitem(sys.modules, "corebytes.gui.main", fake_gui)

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == 0
        assert called == [True]

    def test_gui_missing_extra_fails_closed(self, monkeypatch, capsys):
        """
        When the GUI extra is absent, gui mode refuses non-zero, not a crash.
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", "gui"])
        # A None entry in sys.modules makes `from ... import` raise ImportError.
        monkeypatch.setitem(sys.modules, "corebytes.gui.main", None)

        with pytest.raises(SystemExit) as exc:
            entry.main()

        assert exc.value.code == entry._EXIT_UNIMPLEMENTED
        assert "not available" in capsys.readouterr().err


class TestDefaultCli:
    """Anything that is not a mode is the classic analysis CLI, unchanged."""

    def test_file_argument_delegates_to_cli_main(self, monkeypatch):
        """
        A file path (not a mode keyword) hands over to cli.main.main.
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", "sample.elf"])
        called = []
        fake_main = type(sys)("corebytes.cli.main")
        fake_main.main = lambda: called.append(True)
        monkeypatch.setitem(sys.modules, "corebytes.cli.main", fake_main)

        entry.main()  # the default path returns normally

        assert called == [True]

    def test_flag_is_not_a_mode(self, monkeypatch):
        """
        A leading flag (e.g. --version) is the classic CLI, not a mode.
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes", "--version"])
        called = []
        fake_main = type(sys)("corebytes.cli.main")
        fake_main.main = lambda: called.append(True)
        monkeypatch.setitem(sys.modules, "corebytes.cli.main", fake_main)

        entry.main()

        assert called == [True]

    def test_no_arguments_is_default(self, monkeypatch):
        """
        Bare ``corebytes`` is the classic interactive CLI.
        """
        monkeypatch.delenv(WORKER_ENV, raising=False)
        monkeypatch.setattr(sys, "argv", ["corebytes"])
        called = []
        fake_main = type(sys)("corebytes.cli.main")
        fake_main.main = lambda: called.append(True)
        monkeypatch.setitem(sys.modules, "corebytes.cli.main", fake_main)

        entry.main()

        assert called == [True]
