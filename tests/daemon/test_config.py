"""Tests for the daemon configuration loader."""

from pathlib import Path

from corebytes.config import configs
from corebytes.daemon.config import _MIN_POLL_SECONDS, load_config


def test_load_config_clamps_poll_and_expands(monkeypatch):
    """A sub-floor poll is clamped and ``~`` watch paths are expanded."""
    monkeypatch.setattr(configs, "DAEMON_POLL_INTERVAL_SECONDS", 0.1)
    monkeypatch.setattr(configs, "DAEMON_WATCH_FOLDERS", ("~/Downloads",))
    monkeypatch.setattr(configs, "DAEMON_SKIP_SUFFIXES", (".PART", ".Tmp"))

    cfg = load_config()

    assert cfg.poll_interval == _MIN_POLL_SECONDS
    assert cfg.watch_folders[0] == Path.home() / "Downloads"
    # Suffixes are lowercased so the watcher can compare case-insensitively.
    assert all(suffix == suffix.lower() for suffix in cfg.skip_suffixes)


def test_load_config_keeps_a_sane_poll(monkeypatch):
    """A reasonable poll interval is kept as given."""
    monkeypatch.setattr(configs, "DAEMON_POLL_INTERVAL_SECONDS", 7.5)
    assert load_config().poll_interval == 7.5
