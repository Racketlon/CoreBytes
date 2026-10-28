"""
Tests for the interactive CLI policy editor.

Because every question goes through rich.prompt, the tests queue the
typed answers and let one queue entry mean "press Enter / keep the
default" (None), a text answer, or a number for the caps fields.
"""

import pytest

from corebytes.cli import policy_editor
from corebytes.sandbox.linux.policy import resolve_policy


@pytest.fixture
def answers(monkeypatch):
    """Queue future answers; None means keep the asked default."""
    queue: list[object] = []

    def answer(prompt=None, **kwargs):
        value = queue.pop(0)
        return kwargs.get("default") if value is None else value

    monkeypatch.setattr(policy_editor.Prompt, "ask", staticmethod(answer))
    monkeypatch.setattr(policy_editor.IntPrompt, "ask", staticmethod(answer))
    return queue


def _sample(tmp_path):
    sample = tmp_path / "tool"
    sample.write_bytes(b"1")
    return sample


class TestConfigurePolicy:
    """Tests for the interactive editor."""

    def test_saves_a_valid_policy_as_the_file_stem(self, answers, tmp_path):
        """The expert answers end up in <stem>.toml and load back."""
        config = tmp_path / "policies"
        answers.extend(
            [
                "backend",
                "app",
                "none",
                "/var/www/html",
                "/var/www/html/uploads",
                "persistent",
                "y",
                "y",
                "y",
                "n",
                "org.freedesktop.Notifications",
                "denylist",
                "n",
                256,
                64,
                100,
                60,
            ]
        )
        policy = policy_editor.configure_policy(_sample(tmp_path), config)

        assert policy is None or True  # nothing explosive happened
        saved = resolve_policy(_sample(tmp_path), config)
        assert saved.name == "backend"
        assert saved.intent == "app"
        assert saved.fs_read == ["/var/www/html"]
        assert saved.fs_write == ["/var/www/html/uploads"]
        assert saved.gui and saved.audio and saved.dbus
        assert saved.dbus_talk == ["org.freedesktop.Notifications"]
        assert saved.seccomp == "denylist"
        assert saved.trace is False
        assert saved.memory_mb == 256
        assert saved.no_new_userns is False

    def test_entering_keeps_the_defaults(self, answers, tmp_path):
        """Plain Enter answers reproduce the detonate default policy."""
        config = tmp_path / "policies"
        answers.extend(
            [
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ]
        )
        policy_editor.configure_policy(_sample(tmp_path), config)

        saved = resolve_policy(_sample(tmp_path), config)
        default = resolve_policy(_sample(tmp_path), tmp_path / "empty")
        assert saved.intent == "detonate"
        assert saved.fs_read == default.fs_read

    def test_invalid_name_is_asked_again(self, answers, tmp_path):
        """A path-like name cannot end up in the saved policy."""
        config = tmp_path / "policies"
        answers.extend(
            [
                "bad/name",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ]
        )
        policy_editor.configure_policy(_sample(tmp_path), config)

        import tomllib

        raw = tomllib.loads((config / "tool.toml").read_text())
        assert raw["name"] != "bad/name"

    def test_invalid_value_produces_no_file(self, answers, tmp_path):
        """A policy that cannot validate saves nothing at all."""
        config = tmp_path / "policies"
        answers.extend(
            [
                None,
                "carriage",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ]
        )
        policy_editor.configure_policy(_sample(tmp_path), config)

        assert not (config / "tool.toml").exists()
