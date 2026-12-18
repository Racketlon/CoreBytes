"""Tests for the GUI Settings tab's shared-settings view (invariant 6).

The tab must expose exactly the CLI's allowlist of tunables and read/write the
same ~/.corebytes/settings.json, so the GUI and CLI never drift. The settings
file is redirected to a tmp path so no test touches the real one.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets")
from PySide6.QtWidgets import QApplication  # noqa: E402

from corebytes.config import settings as s  # noqa: E402
from corebytes.gui.tabs.settings import SettingsTab  # noqa: E402


@pytest.fixture(scope="module")
def app() -> QApplication:
    return QApplication.instance() or QApplication([])


@pytest.fixture
def _tmp_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(s, "SETTINGS_PATH", tmp_path / "settings.json")
    return tmp_path


def _tab() -> SettingsTab:
    # The tab only needs a window with a save_settings attribute (connected to
    # the Save button); it never calls it during construction.
    return SettingsTab(SimpleNamespace(save_settings=lambda: None))


def test_tab_exposes_exactly_the_registry(
    app: QApplication, _tmp_settings: Path
) -> None:
    tab = _tab()
    assert set(tab.tunables) == {spec.id for spec in s.REGISTRY}


def test_tab_saves_to_the_shared_store(app: QApplication, _tmp_settings: Path) -> None:
    tab = _tab()
    tab.tunables["entropy_threshold"].setValue(6.5)
    assert tab.save_tunables() == []
    # Persisted in the same file the CLI reads.
    assert s.get_value("entropy_threshold", 4.0) == 6.5


def test_tab_loads_a_stored_override(app: QApplication, _tmp_settings: Path) -> None:
    s.set_value("ha_timeout_seconds", 120)
    tab = _tab()  # construction calls load_tunables()
    assert tab.tunables["ha_timeout_seconds"].value() == 120


def test_tab_controls_are_bounded_to_the_spec(
    app: QApplication, _tmp_settings: Path
) -> None:
    tab = _tab()
    widget = tab.tunables["entropy_threshold"]  # bounds 0..8
    widget.setValue(999)  # a spin box clamps to its maximum
    assert widget.value() <= 8.0
