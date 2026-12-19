"""Tests for the user-settings override layer (config/settings.py).

The focus is the security contract: only allowlisted keys are touchable, every
value is bounded, and applying overrides at startup fails closed (never raises,
keeps the shipped default on anything invalid). The settings file is redirected
to a tmp path so no test touches the real ~/.corebytes.
"""

from pathlib import Path

import pytest

from corebytes.config import settings as s


@pytest.fixture(autouse=True)
def _tmp_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the settings file at a throwaway path for every test."""
    path = tmp_path / "settings.json"
    monkeypatch.setattr(s, "SETTINGS_PATH", path)
    return path


def test_coerce_validates_type_and_bounds() -> None:
    spec = s.spec_for("entropy_threshold")  # float 0..8
    assert spec.coerce("6.5") == 6.5
    assert spec.coerce(0) == 0.0
    with pytest.raises(s.SettingsError):
        spec.coerce(99)  # above max
    with pytest.raises(s.SettingsError):
        spec.coerce(-1)  # below min
    with pytest.raises(s.SettingsError):
        spec.coerce("not a number")
    with pytest.raises(s.SettingsError):
        spec.coerce(True)  # a bool is not a number here


def test_int_setting_rejects_floats_out_of_range() -> None:
    spec = s.spec_for("ha_timeout_seconds")  # int 0..3600
    assert spec.coerce("120") == 120
    assert isinstance(spec.coerce("120"), int)
    with pytest.raises(s.SettingsError):
        spec.coerce(10_000)


def test_set_get_reset_round_trip() -> None:
    assert s.get_value("entropy_threshold", 4.0) == 4.0  # unset -> default
    s.set_value("entropy_threshold", 6.5)
    assert s.get_value("entropy_threshold", 4.0) == 6.5
    s.reset_value("entropy_threshold")
    assert s.get_value("entropy_threshold", 4.0) == 4.0


def test_unknown_id_is_refused_everywhere() -> None:
    for call in (
        lambda: s.spec_for("nope"),
        lambda: s.set_value("nope", 1),
        lambda: s.reset_value("nope"),
    ):
        with pytest.raises(s.SettingsError):
            call()


def test_out_of_range_set_is_refused_and_not_persisted(_tmp_settings: Path) -> None:
    with pytest.raises(s.SettingsError):
        s.set_value("entropy_threshold", 99)
    # Nothing was written, so the file stays absent and the default stands.
    assert not _tmp_settings.exists()
    assert s.get_value("entropy_threshold", 4.0) == 4.0


def test_load_raw_fails_closed_on_corrupt_file(_tmp_settings: Path) -> None:
    _tmp_settings.write_text("{ this is not json")
    assert s.load_raw() == {}


def test_reset_all_clears_known_keys_but_keeps_strangers(_tmp_settings: Path) -> None:
    s.save_raw({"entropy_threshold": 6.5, "some_future_key": 1})
    s.reset_all()
    data = s.load_raw()
    assert "entropy_threshold" not in data
    assert data.get("some_future_key") == 1  # unrelated keys are preserved


def test_apply_user_overrides_applies_only_valid_allowlisted_values() -> None:
    s.save_raw(
        {
            "entropy_threshold": 6.5,  # valid -> applied
            "ha_timeout_seconds": 999999,  # out of range -> skipped
            "HELPER_SOCKET_PATH": "/evil",  # not an id -> ignored
            "report_tail_lines": 10,  # valid -> applied
        }
    )
    ns = {
        "THRESHOLD": 4.0,
        "HYBRID_ANALYSIS_MAX_WAIT_TIME": 900,
        "REPORT_TAIL_LINES": 20,
        "HELPER_SOCKET_PATH": "/run/corebytes/helper.sock",
    }
    applied = s.apply_user_overrides(ns)

    assert ns["THRESHOLD"] == 6.5
    assert ns["REPORT_TAIL_LINES"] == 10
    # Out-of-range override was skipped: the shipped default stands.
    assert ns["HYBRID_ANALYSIS_MAX_WAIT_TIME"] == 900
    # A key that is not a registry id can never touch the namespace.
    assert ns["HELPER_SOCKET_PATH"] == "/run/corebytes/helper.sock"
    assert applied == {"entropy_threshold": 6.5, "report_tail_lines": 10}


def test_apply_user_overrides_never_raises_on_garbage(_tmp_settings: Path) -> None:
    _tmp_settings.write_text("not json at all")
    # Must return cleanly (fail closed), leaving the namespace untouched.
    ns = {"THRESHOLD": 4.0}
    assert s.apply_user_overrides(ns) == {}
    assert ns["THRESHOLD"] == 4.0


def test_registry_excludes_every_confinement_knob() -> None:
    # The allowlist must never expose a confinement value: no human-gate, seccomp,
    # policy, sandbox-path or helper-ABI key may be settable.
    forbidden = (
        "HUMAN_GATE",
        "SECCOMP",
        "POLICY_",
        "SANDBOX_",
        "HELPER_SOCKET",
        "HELPER_PROTOCOL",
        "HELPER_CGROUP",
    )
    for spec in s.REGISTRY:
        assert not any(token in spec.config_key for token in forbidden), spec.id
