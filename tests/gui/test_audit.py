"""
The action log stays local and never breaks the UI.
"""

import json

from corebytes.gui import audit


def test_log_action_appends_json(tmp_path, monkeypatch):
    path = tmp_path / "actions.log"
    monkeypatch.setattr(audit, "GUI_ACTION_LOG_PATH", path)
    audit.log_action("test_event", value=42)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event"] == "test_event"
    assert record["value"] == 42
    assert "at" in record


def test_log_action_survives_unwritable_path(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "GUI_ACTION_LOG_PATH", tmp_path / "missing" / "log")
    audit.log_action("test_event")
