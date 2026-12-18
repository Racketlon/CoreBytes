"""Tests for the ``corebytes settings`` CLI view (cli/settings_cli.py).

Exercises list/get/set/reset/reset-all/path through ``run_cli``, checking exit
codes and output, with the settings file redirected to a tmp path.
"""

from pathlib import Path

import pytest

from corebytes.cli import settings_cli
from corebytes.config import settings as s


@pytest.fixture(autouse=True)
def _tmp_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "settings.json"
    monkeypatch.setattr(s, "SETTINGS_PATH", path)
    monkeypatch.setattr(settings_cli, "SETTINGS_PATH", path)
    return path


def test_list_shows_defaults(capsys: pytest.CaptureFixture[str]) -> None:
    assert settings_cli.run_cli(["list"]) == 0
    out = capsys.readouterr().out
    assert "entropy_threshold" in out
    assert "ha_timeout_seconds" in out


def test_no_subcommand_defaults_to_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert settings_cli.run_cli([]) == 0
    assert "entropy_threshold" in capsys.readouterr().out


def test_set_then_get(capsys: pytest.CaptureFixture[str]) -> None:
    assert settings_cli.run_cli(["set", "entropy_threshold", "6.5"]) == 0
    capsys.readouterr()
    assert settings_cli.run_cli(["get", "entropy_threshold"]) == 0
    assert capsys.readouterr().out.strip() == "6.5"


def test_set_out_of_range_is_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert settings_cli.run_cli(["set", "entropy_threshold", "99"]) == 1
    assert "maximum" in capsys.readouterr().err


def test_set_unknown_id_is_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert settings_cli.run_cli(["set", "bogus", "1"]) == 1
    assert "unknown setting" in capsys.readouterr().err


def test_reset_and_reset_all(capsys: pytest.CaptureFixture[str]) -> None:
    settings_cli.run_cli(["set", "entropy_threshold", "6.5"])
    settings_cli.run_cli(["set", "ha_timeout_seconds", "120"])
    capsys.readouterr()
    assert settings_cli.run_cli(["reset", "entropy_threshold"]) == 0
    assert "reset to default" in capsys.readouterr().out
    assert settings_cli.run_cli(["reset-all"]) == 0
    # Everything is back to defaults now.
    assert s.load_raw() == {}


def test_path_prints_the_file_location(
    capsys: pytest.CaptureFixture[str], _tmp_settings: Path
) -> None:
    assert settings_cli.run_cli(["path"]) == 0
    assert str(_tmp_settings) in capsys.readouterr().out


def test_monitors_lists_custom_and_reports_errors(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from corebytes.monitoring import monitor_config as mc

    mon_dir = tmp_path / "monitor"
    mon_dir.mkdir()
    (mon_dir / "good.toml").write_text(
        'name = "watch-x"\nplatform = "linux"\nintents = ["detonate"]\n'
        'pattern = "connect"\nreason = "connected out"\nenabled = true\n'
    )
    (mon_dir / "bad.toml").write_text('name = "nope"\nplatform = "bsd"\n')
    monkeypatch.setattr(mc, "MONITOR_DIR", mon_dir)

    # A broken file makes the command report non-zero so a script sees it.
    assert settings_cli.run_cli(["monitors"]) == 1
    out = capsys.readouterr().out
    assert "watch-x" in out
    assert "enabled" in out
    assert "INVALID" in out and "bad.toml" in out
