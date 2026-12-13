"""
Tests for the CLI display helpers.
These are presentation-only: the welcome banner, the error panel and the
sandbox policy summary. The policy lookup is stubbed so the tests do not
depend on the sandbox policy engine.
"""

from pathlib import Path

import corebytes.cli.display as display
from corebytes.cli.display import show_error, show_policy, welcome


def _policy():
    return {
        "name": "default",
        "intent": "unknown",
        "network": "off",
        "fs_read": "system",
        "fs_write": "/tmp",
        "home": "tmpfs",
        "gui": False,
        "audio": False,
        "dbus": False,
        "dbus_talk": [],
        "seccomp": "denylist",
        "trace": "off",
        "userns": "disabled",
        "memory_mb": 256,
        "pids_max": 64,
        "cpu_percent": 100,
        "timeout": 30,
    }


class TestWelcome:
    """
    Tests for welcome.
    """

    def test_prints_banner(self, capture):
        """
        The welcome banner names the tool and its purpose.
        """
        buffer = capture(display)
        welcome()
        out = buffer.getvalue()
        assert "CoreBytes" in out
        assert "Malware Analysis" in out


class TestShowError:
    """
    Tests for show_error.
    """

    def test_prints_message(self, capture):
        """
        The error text is shown in the panel.
        """
        buffer = capture(display)
        show_error("File not found: /x")
        assert "File not found: /x" in buffer.getvalue()


class TestShowPolicy:
    """
    Tests for show_policy.
    """

    def test_renders_policy_fields(self, capture, monkeypatch):
        """
        Every field of the resolved policy summary is shown.
        """
        monkeypatch.setattr(
            display, "resolve_policy", lambda _path, _folder=None: _policy
        )
        monkeypatch.setattr(display, "describe", lambda _policy: _policy())
        buffer = capture(display)
        show_policy(Path("/bin/ls"))
        out = buffer.getvalue()
        assert "policy: default" in out
        assert "network: off" in out
        assert "trace: off" in out
        assert "user namespaces" in out

    def test_policy_failure_is_silent(self, capture, monkeypatch):
        """
        A missing policy description never blocks the run.
        """

        def boom(_path, _folder=None):
            raise RuntimeError("no policy")

        monkeypatch.setattr(display, "resolve_policy", boom)
        buffer = capture(display)
        show_policy(Path("/bin/ls"))
        assert buffer.getvalue() == ""

    def test_companion_policy_is_what_is_shown(self, tmp_path, capture, monkeypatch):
        """
        show_policy and the sandbox resolve the same policy.
        """
        from corebytes.cli.display import show_policy as show
        from corebytes.sandbox.linux.policy import describe, resolve_policy

        sample = tmp_path / "python"
        sample.write_bytes(b"x")
        config = tmp_path / "policies"
        config.mkdir()
        (config / "python.toml").write_text(
            'name = "python-backend"\nintent = "app"\n' 'fs_read = ["/var/www/html"]\n'
        )
        from corebytes.sandbox.policy import mark_policy_trusted

        mark_policy_trusted(sample, config)
        monkeypatch.setattr("corebytes.sandbox.policy.SANDBOX_CONFIG_FOLDER", config)
        buffer = capture(display)
        show(sample)
        shown = describe(resolve_policy(sample, config))
        assert "policy: python-backend" in buffer.getvalue()
        assert shown["fs_read"] == "/var/www/html"
        # The displayed policy is the enforced one: a companion cannot grant
        # host network or arbitrary scopes to the analysed file.
        assert shown["network"] == "none"
        assert shown["seccomp"] == "denylist"
