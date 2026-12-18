"""Tests for the extensible custom-monitoring loader (monitor_config.py).

Focus: the loader is additive and fail-closed. Valid user monitors load and
filter by platform/intent/enabled; an invalid file is skipped (never crashes
analysis) but is reported by load_errors; and the signals table only ever gains
rows from this layer, never loses any.
"""

from pathlib import Path

import pytest

from corebytes.monitoring import monitor_config as mc
from corebytes.monitoring import signals

_VALID = """
name = "my-rule"
platform = "linux"
intents = ["detonate"]
pattern = "connect\\\\(.+evil"
reason = "connected to the evil host"
enabled = true
"""


def _write(dir_: Path, filename: str, text: str) -> None:
    dir_.mkdir(parents=True, exist_ok=True)
    (dir_ / filename).write_text(text)


def test_valid_monitor_loads_and_filters(tmp_path: Path) -> None:
    _write(tmp_path, "r.toml", _VALID)
    monitors = mc.load_custom_monitors(tmp_path)
    assert len(monitors) == 1
    mon = monitors[0]
    assert mon.name == "my-rule"
    assert mon.applies_to("linux", "detonate") is True
    assert mon.applies_to("linux", "app") is False  # intent not listed
    assert mon.applies_to("windows", "detonate") is False  # wrong platform


def test_always_intent_applies_to_every_intent(tmp_path: Path) -> None:
    _write(tmp_path, "r.toml", _VALID.replace('["detonate"]', '["always"]'))
    mon = mc.load_custom_monitors(tmp_path)[0]
    assert mon.applies_to("linux", "app") is True
    assert mon.applies_to("linux", "browser") is True


def test_disabled_monitor_loads_but_does_not_apply(tmp_path: Path) -> None:
    _write(tmp_path, "r.toml", _VALID.replace("enabled = true", "enabled = false"))
    mon = mc.load_custom_monitors(tmp_path)[0]
    assert mon.enabled is False
    assert mon.applies_to("linux", "detonate") is False
    # And it contributes no signal rows.
    assert mc.custom_signal_rows("linux", "detonate", tmp_path) == []


def test_custom_signal_rows_returns_enabled_matches(tmp_path: Path) -> None:
    _write(tmp_path, "r.toml", _VALID)
    rows = mc.custom_signal_rows("linux", "detonate", tmp_path)
    assert rows == [("connect\\(.+evil", "connected to the evil host")]


@pytest.mark.parametrize(
    "bad",
    [
        _VALID.replace('platform = "linux"', 'platform = "bsd"'),  # unknown os
        _VALID.replace('intents = ["detonate"]', 'intents = ["nope"]'),  # bad intent
        _VALID.replace("connect\\\\(.+evil", "([unclosed"),  # bad regex
        _VALID.replace('name = "my-rule"', 'name = "Bad Name"'),  # bad name chars
        _VALID + '\nextra = "x"\n',  # stray key
        _VALID.replace('reason = "connected to the evil host"', "reason = 5"),  # type
    ],
)
def test_invalid_file_is_skipped_and_reported(tmp_path: Path, bad: str) -> None:
    _write(tmp_path, "r.toml", bad)
    # Skipped by the loader (fail closed): no monitor, analysis unaffected.
    assert mc.load_custom_monitors(tmp_path) == []
    # But surfaced for the user to fix.
    errors = mc.load_errors(tmp_path)
    assert len(errors) == 1


def test_missing_folder_yields_no_monitors(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist"
    assert mc.load_custom_monitors(missing) == []
    assert mc.custom_signal_rows("linux", "detonate", missing) == []


def test_duplicate_name_first_file_wins(tmp_path: Path) -> None:
    _write(tmp_path, "a.toml", _VALID)
    _write(tmp_path, "b.toml", _VALID.replace("the evil host", "a second copy"))
    monitors = mc.load_custom_monitors(tmp_path)
    assert len(monitors) == 1
    assert monitors[0].reason == "connected to the evil host"


def test_signals_table_appends_custom_rows_additively(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The built-in Linux detonate table has rows; custom rows are appended after.
    builtin = signals.syscall_signals_for_platform("linux", "detonate")

    monkeypatch.setattr(
        "corebytes.monitoring.monitor_config.custom_signal_rows",
        lambda platform, intent: [("CUSTOM_PATTERN", "a custom reason")],
    )
    combined = signals.syscall_signals_for_platform("linux", "detonate")

    # Additive: every built-in row is still present, and the custom row is added.
    assert combined[: len(builtin)] == builtin
    assert ("CUSTOM_PATTERN", "a custom reason") in combined


def test_signals_table_survives_a_broken_custom_layer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    builtin_count = len(signals.syscall_signals_for_platform("linux", "detonate"))

    def boom(platform: str, intent: str):
        raise RuntimeError("monitor config exploded")

    monkeypatch.setattr("corebytes.monitoring.monitor_config.custom_signal_rows", boom)
    # A broken custom layer must not take down the built-in monitor (fail closed).
    rows = signals.syscall_signals_for_platform("linux", "detonate")
    assert len(rows) == builtin_count
