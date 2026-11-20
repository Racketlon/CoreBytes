"""
The policy editor must save numeric fields as numbers.
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from corebytes.gui import service  # noqa: E402


def test_save_converts_numeric_fields(monkeypatch, tmp_path):
    from corebytes.gui.tabs.policy_dialog import PolicyDialog

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    QApplication.instance() or QApplication([])
    dialog = PolicyDialog(None)
    dialog.name_edit.setText("1 Minute Runs")

    dialog.save()

    assert dialog.saved_name == "1 Minute Runs"
    saved = service.policy_by_name("1 Minute Runs")
    assert saved.memory_mb == 1024
    assert saved.pids_max == 128
    assert saved.cpu_percent == 200


def test_builtin_name_row_does_not_break_save(monkeypatch, tmp_path):
    """
    A built-in's reserved 'name' must not leak into the saved values.
    """
    from corebytes.gui.tabs.policy_dialog import PolicyDialog

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    QApplication.instance() or QApplication([])
    dialog = PolicyDialog(None)
    # Select the first built-in (detonate) and give it a real new name.
    dialog.on_select(0)
    assert "name" not in dialog.fields
    dialog.name_edit.setText("MyProfile")
    dialog.save()
    assert dialog.saved_name == "MyProfile"
    assert service.policy_by_name("MyProfile").name == "MyProfile"


def test_app_policy_dialog_uses_app_key(monkeypatch, tmp_path):
    """
    Configuring a policy for a file keys it by the app stem.
    """
    from corebytes.gui.tabs.policy_dialog import PolicyDialog

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    QApplication.instance() or QApplication([])
    dialog = PolicyDialog(None, app_name="firefox-esr")
    assert dialog.app_name == "firefox-esr"
    assert "name" not in dialog.fields
    dialog.save()
    assert (tmp_path / "firefox-esr.trusted").is_file()
    assert service.policy_by_name("firefox-esr").name == "firefox-esr"
