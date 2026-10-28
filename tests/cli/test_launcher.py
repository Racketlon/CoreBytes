"""
Tests for the CLI launcher helpers.

The launcher resolves what the user typed into a real file and, when that
file is a wrapper script, follows the ``exec`` chain to the program that
actually runs. Everything here uses temporary scripts and real system
binaries, so it needs no network and no analysis engine.
"""

from pathlib import Path

from rich.prompt import Prompt

from corebytes.cli.launcher import (
    _exec_tokens,
    _is_launcher_script,
    _script_exec_target,
    follow_launcher,
    get_file_path,
    locate_file,
)


class TestLocateFile:
    """Tests for locate_file."""

    def test_existing_path_is_returned(self, tmp_path):
        """A path that already points at a file is used as-is."""
        target = tmp_path / "sample.bin"
        target.write_bytes(b"MZ")
        assert locate_file(str(target)) == target

    def test_bare_name_found_on_path(self):
        """A bare command name is looked up on PATH."""
        resolved = locate_file("ls")
        assert resolved.is_file()
        assert resolved.name == "ls"

    def test_missing_absolute_path_is_returned_unchanged(self):
        """A path with a separator is not searched on PATH."""
        missing = "/no/such/place/sample.bin"
        assert locate_file(missing) == Path(missing)

    def test_unknown_name_is_returned_unchanged(self):
        """An unknown bare name falls back to the literal path."""
        name = "corebytes-no-such-binary-xyz"
        assert locate_file(name) == Path(name)


class TestGetFilePath:
    """Tests for get_file_path."""

    def test_uses_argument_when_present(self, tmp_path):
        """A file given on the command line wins over the prompt."""
        target = tmp_path / "sample.bin"
        target.write_bytes(b"MZ")
        args = type("Args", (), {"file": str(target)})()
        assert get_file_path(args) == target

    def test_prompts_when_no_argument(self, tmp_path, monkeypatch):
        """Without an argument the interactive prompt is used."""
        target = tmp_path / "sample.bin"
        target.write_bytes(b"MZ")
        monkeypatch.setattr(Prompt, "ask", staticmethod(lambda *a, **k: str(target)))
        args = type("Args", (), {"file": None})()
        assert get_file_path(args) == target


class TestIsLauncherScript:
    """Tests for _is_launcher_script."""

    def test_shebang_is_a_launcher(self, tmp_path):
        """A file starting with #! is a launcher script."""
        script = tmp_path / "launcher"
        script.write_text("#!/bin/sh\nexec /bin/ls\n")
        assert _is_launcher_script(script) is True

    def test_binary_is_not_a_launcher(self, tmp_path):
        """A file without a shebang is not a launcher script."""
        blob = tmp_path / "blob"
        blob.write_bytes(b"\x7fELF\x02\x01\x01\x00")
        assert _is_launcher_script(blob) is False

    def test_missing_file_is_not_a_launcher(self, tmp_path):
        """An unreadable path is reported as not a launcher, not raised."""
        assert _is_launcher_script(tmp_path / "nope") is False


class TestExecTokens:
    """Tests for _exec_tokens."""

    def test_simple_exec(self):
        """An exec line yields the program, dropping option flags."""
        assert _exec_tokens("exec /bin/ls -la") == ["/bin/ls"]

    def test_positional_interpolation_is_dropped(self):
        """A trailing ``"$@"`` is passed through, not treated as an argument."""
        assert _exec_tokens('exec /bin/ls "$@"') == ["/bin/ls"]

    def test_unresolvable_exec_is_rejected(self):
        """``exec "$@"`` names no program and is rejected."""
        assert _exec_tokens('exec "$@"') is None

    def test_shell_command_is_rejected(self):
        """``exec sh -c ...`` is opaque and is rejected."""
        assert _exec_tokens('exec sh -c "echo hi"') is None

    def test_non_exec_line_is_rejected(self):
        """A line that does not start with exec is ignored."""
        assert _exec_tokens("echo hello") is None

    def test_bare_exec_is_rejected(self):
        """``exec`` with no program is rejected."""
        assert _exec_tokens("exec") is None


class TestScriptExecTarget:
    """Tests for _script_exec_target."""

    def test_absolute_target_is_returned(self, tmp_path):
        """An absolute exec target is returned directly."""
        script = tmp_path / "launcher"
        script.write_text("#!/bin/sh\nexec /bin/ls\n")
        assert _script_exec_target(script) == Path("/bin/ls")

    def test_last_exec_wins(self, tmp_path):
        """When several exec calls appear, the last one is the real target."""
        script = tmp_path / "launcher"
        script.write_text("#!/bin/sh\nexec /bin/true\nexec /bin/ls\n")
        assert _script_exec_target(script) == Path("/bin/ls")

    def test_no_exec_returns_none(self, tmp_path):
        """A script without an exec call has no target."""
        script = tmp_path / "launcher"
        script.write_text("#!/bin/sh\necho hi\n")
        assert _script_exec_target(script) is None

    def test_missing_file_returns_none(self, tmp_path):
        """An unreadable script is reported as no target, not raised."""
        assert _script_exec_target(tmp_path / "nope") is None


class TestFollowLauncher:
    """Tests for follow_launcher."""

    def test_plain_binary_is_returned_as_is(self):
        """A real binary is not a script, so it is returned unchanged."""
        assert follow_launcher(Path("/bin/ls")) == Path("/bin/ls")

    def test_single_hop_script(self, tmp_path):
        """A script ending in exec /bin/ls resolves to /bin/ls."""
        script = tmp_path / "launcher"
        script.write_text('#!/bin/sh\nexec /bin/ls "$@"\n')
        assert follow_launcher(script) == Path("/bin/ls")

    def test_chained_scripts(self, tmp_path):
        """Wrapper scripts are followed until a real binary is reached."""
        inner = tmp_path / "inner"
        inner.write_text("#!/bin/sh\nexec /bin/ls\n")
        outer = tmp_path / "outer"
        outer.write_text(f"#!/bin/sh\nexec {inner}\n")
        assert follow_launcher(outer) == Path("/bin/ls")

    def test_missing_target_returns_none(self, tmp_path):
        """A script whose target does not exist resolves to None."""
        script = tmp_path / "launcher"
        script.write_text("#!/bin/sh\nexec /no/such/program\n")
        assert follow_launcher(script) is None

    def test_script_without_exec_returns_none(self, tmp_path):
        """A script with no resolvable exec resolves to None."""
        script = tmp_path / "launcher"
        script.write_text("#!/bin/sh\necho hello\n")
        assert follow_launcher(script) is None

    def test_cycle_returns_none(self, tmp_path):
        """A loop of scripts is detected instead of spinning forever."""
        first = tmp_path / "one"
        second = tmp_path / "two"
        first.write_text(f"#!/bin/sh\nexec {second}\n")
        second.write_text(f"#!/bin/sh\nexec {first}\n")
        assert follow_launcher(first) is None

    def test_depth_limit_returns_none(self, tmp_path):
        """A chain longer than max_depth gives up instead of looping."""
        script = tmp_path / "launcher"
        script.write_text("#!/bin/sh\nexec /bin/ls\n")
        assert follow_launcher(script, max_depth=0) is None
