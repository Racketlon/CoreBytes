"""
Tests for per-instance and global runtime-monitor selection in config/settings.

Covers the resolution order (per-instance > global > default-enabled), that only
an explicit false disables a monitor, name validation, and that a malformed
``monitors`` section fails closed to "enabled" rather than hiding a monitor.
"""

from pathlib import Path

import pytest

from corebytes.config import settings as s


@pytest.fixture(autouse=True)
def _tmp_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "settings.json"
    monkeypatch.setattr(s, "SETTINGS_PATH", path)
    return path


def test_default_is_enabled() -> None:
    assert s.monitor_enabled("SnortMonitor") is True
    assert s.monitor_enabled("SnortMonitor", instance="box-1") is True


def test_global_disable_then_enable() -> None:
    s.set_monitor("SnortMonitor", False)
    assert s.monitor_enabled("SnortMonitor") is False
    s.set_monitor("SnortMonitor", True)
    assert s.monitor_enabled("SnortMonitor") is True


def test_per_instance_overrides_global() -> None:
    s.set_monitor("SnortMonitor", False)  # off globally
    s.set_monitor("SnortMonitor", True, instance="box-1")  # on for one instance
    assert s.monitor_enabled("SnortMonitor") is False
    assert s.monitor_enabled("SnortMonitor", instance="box-1") is True
    # An instance with no override falls back to the global choice.
    assert s.monitor_enabled("SnortMonitor", instance="other") is False


def test_reset_monitor_restores_default() -> None:
    s.set_monitor("SnortMonitor", False)
    s.reset_monitor("SnortMonitor")
    assert s.monitor_enabled("SnortMonitor") is True


def test_invalid_name_is_rejected() -> None:
    with pytest.raises(s.SettingsError):
        s.set_monitor("bad name!", False)


def test_overrides_listing_merges_scopes() -> None:
    s.set_monitor("A", False)
    s.set_monitor("B", True, instance="box-1")
    assert s.monitor_overrides() == {"A": False}
    assert s.monitor_overrides(instance="box-1") == {"A": False, "B": True}


def test_malformed_section_fails_closed_to_enabled(_tmp_settings: Path) -> None:
    # A corrupt "monitors" value must never silently disable a monitor.
    _tmp_settings.write_text('{"monitors": "not-an-object"}')
    assert s.monitor_enabled("SnortMonitor") is True


def test_monitor_selection_does_not_touch_scalar_settings() -> None:
    # The monitors section lives beside, not inside, the scalar allowlist.
    s.set_monitor("SnortMonitor", False)
    assert s.load_raw().get("entropy_threshold") is None
