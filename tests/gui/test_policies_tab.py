"""
Offscreen checks for the Policies tab (the per-app policy section).
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QMessageBox

from corebytes.gui import service
from corebytes.gui.main import Window

_WINDOWS: list[Window] = []


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


def _make_window(monkeypatch, policies=None, deleted=None):
    for name in (
        "load_settings",
        "list_instances",
        "list_profiles",
        "cache_entries",
        "repair_cache_flags",
    ):
        defaults = service.DEFAULT_SETTINGS if name == "load_settings" else []
        monkeypatch.setattr(service, name, lambda d=defaults: d)
    monkeypatch.setattr(service, "app_policies", lambda: policies or [])
    monkeypatch.setattr(
        service,
        "delete_app_policy",
        lambda name: deleted.append(name) or True if deleted is not None else True,
    )
    window = Window()
    _WINDOWS.append(window)
    return window


def test_policies_tab_lists_and_deletes(app, monkeypatch):
    policies = [
        {
            "name": "Firefox",
            "key": "firefox-esr",
            "values": {},
            "toml": "name = 'Firefox'",
        }
    ]
    deleted: list[str] = []
    window = _make_window(monkeypatch, policies, deleted)
    tab = window.policies
    assert tab.list.count() == 1
    assert tab.list.item(0).text() == "Firefox (firefox-esr)"
    assert "Firefox" in tab.toml.toPlainText()
    assert window.tabs.tabText(window.tabs.indexOf(tab)) == "Policies"

    monkeypatch.setattr(
        QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes
    )
    tab.delete_policy()
    assert deleted == ["firefox-esr"]
    window.close()


def test_rename_app_policy(tmp_path, monkeypatch):
    """
    Changing the name field renames the .toml and keeps .trusted.
    """
    from corebytes.gui import service

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    (tmp_path / "old.toml").write_text('name = "Old"\n')
    (tmp_path / "old.trusted").write_text("trusted\n")
    values = {"name": "new", "intent": "app", "network": "none"}
    path = service.rename_app_policy("old", "new", values)
    assert path.stem == "new"
    assert (tmp_path / "new.trusted").is_file()
    assert not (tmp_path / "old.toml").exists()
    assert not (tmp_path / "old.trusted").exists()


def test_save_keeps_app_key_and_friendly_toml_name(tmp_path, monkeypatch):
    from corebytes.gui import service

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    values = {
        "name": "Firefox",
        "intent": "browser",
        "network": "host",
        "home_mode": "persistent",
        "fs_read": [],
        "fs_write": [],
        "gui": True,
        "audio": True,
        "dbus": False,
        "dbus_talk": [],
        "seccomp": "denylist",
        "trace": False,
        "no_new_userns": True,
        "memory_mb": 0,
        "pids_max": 0,
        "cpu_percent": 0,
        "timeout": 0,
    }
    path = service.save_app_policy_values("firefox-esr", values)
    assert path.stem == "firefox-esr"  # the app key never changes
    assert "Firefox" in path.read_text()  # friendly label is kept
    assert (tmp_path / "firefox-esr.trusted").is_file()
