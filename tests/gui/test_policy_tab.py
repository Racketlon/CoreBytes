"""
Offscreen checks for the Profiles tab editor.
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QLineEdit

from corebytes.gui import service
from corebytes.gui.tabs.policy import PolicyTab
from corebytes.gui.main import Window

_WINDOWS: list[Window] = []


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


def test_profile_save_converts_numeric_fields(app, monkeypatch, tmp_path):
    saved: dict = {}
    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    monkeypatch.setattr(
        service,
        "rename_profile",
        lambda old, new, values: saved.update(values) or tmp_path / "x.toml",
    )
    window = Window()
    _WINDOWS.append(window)
    tab = PolicyTab(window)
    tab.current_name = "detonate"
    tab._profile_values = {
        "name": "detonate",
        "memory_mb": 1024,
        "pids_max": 128,
        "cpu_percent": 200,
        "timeout": 30,
    }
    tab.fields = {
        "name": QLineEdit("NewProfile"),
        "memory_mb": QLineEdit("1024"),
        "pids_max": QLineEdit("128"),
        "cpu_percent": QLineEdit("200"),
        "timeout": QLineEdit("60"),
    }
    tab.save_profile()
    assert saved["memory_mb"] == 1024
    assert saved["pids_max"] == 128
    assert saved["cpu_percent"] == 200
    assert saved["timeout"] == 60
    window.close()
