"""
Offscreen smoke test for the window, its tray, filter and notifications.
"""

import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QMessageBox,
    QSystemTrayIcon,
)

from corebytes.gui import service
from corebytes.gui.main import Window

_WINDOWS: list[Window] = []


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


def test_window_has_all_tabs_and_tray(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    window = Window()
    _WINDOWS.append(window)
    assert [window.tabs.tabText(i) for i in range(window.tabs.count())] == [
        "Home",
        "Analysis",
        "Policies",
        "Profiles",
        "Processes",
        "Report",
        "Cache",
        "AI Investigation",
        "Settings",
        "Help",
    ]
    assert window.tray_icon.isVisible()
    assert (
        window.processes.table.editTriggers()
        == QAbstractItemView.EditTrigger.NoEditTriggers
    )
    assert window.settings.notify_finished.isChecked()
    window.close()


def test_processes_filter_hides_rows(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    window = Window()
    _WINDOWS.append(window)
    window.on_processes(
        [
            {
                "app": "sample-a.exe",
                "status": "running",
                "pid": 111,
                "reason": "",
                "file": "C:\\tmp\\a.exe",
            },
            {
                "app": "sample-b.exe",
                "status": "stopped",
                "pid": 222,
                "reason": "policy",
                "file": "C:\\tmp\\b.exe",
            },
        ]
    )
    table = window.processes.table
    assert table.rowCount() == 2

    window.processes.search.setText("policy")
    assert [table.isRowHidden(row) for row in range(2)] == [True, False]
    window.processes.search.setText("SAMPLE-A")
    assert [table.isRowHidden(row) for row in range(2)] == [False, True]
    window.processes.search.clear()
    assert [table.isRowHidden(row) for row in range(2)] == [False, False]
    window.close()


def test_analysis_has_no_policy_or_cache_switch(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    window = Window()
    _WINDOWS.append(window)
    assert not hasattr(window.analysis, "profile")
    assert not hasattr(window.analysis, "cache")
    assert not hasattr(window.settings, "use_cache")
    assert window.analysis.options() == {
        "use_osint": True,
        "use_dynamic": True,
    }
    window.close()


def test_worker_result_is_delivered_and_released(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    window = Window()
    _WINDOWS.append(window)
    seen = []
    window.run_worker(
        lambda: 42, on_finished=seen.append, label="test", log_to_output=False
    )
    # Wait for both the result AND the worker's release from active_workers: the
    # release runs on the thread's finished signal, which can fire just after
    # on_finished delivers the result, so breaking on `seen` alone races.
    for _ in range(100):
        app.processEvents()
        if seen and not window.active_workers:
            break
        time.sleep(0.01)
    assert seen == [42]
    assert window.active_workers == []
    window.close()


def test_sandbox_refuses_flagged_file(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    monkeypatch.setattr(service, "cached_block", lambda path: True)
    warnings = []
    monkeypatch.setattr(
        QMessageBox, "warning", lambda *args, **kwargs: warnings.append(args)
    )
    window = Window()
    _WINDOWS.append(window)
    window.home.file_edit.setText("/bin/echo")
    window.start_sandbox()
    assert warnings
    assert window.last_report is None
    window.close()


def test_ai_chunks_stay_in_one_block(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    window = Window()
    _WINDOWS.append(window)
    window.on_ai_chunk("The ")
    window.on_ai_chunk("file was flagged.")
    window.on_ai_answer("The file was flagged.")
    text = window.investigation.chat.toPlainText()
    assert text == "CoreBytes: The file was flagged."
    assert window.investigation.chat.document().blockCount() == 1
    window.close()


def test_ai_answer_renders_markdown(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    window = Window()
    _WINDOWS.append(window)
    answer = "*   **Persistence:** Run key write\n*   **Network:** 1.2.3.4"
    window.on_ai_chunk(answer)
    window.on_ai_answer(answer)
    html_out = window.investigation.chat.toHtml()
    assert "<ul" in html_out
    assert "<li" in html_out
    assert "font-weight:700" in html_out
    assert "Persistence: Run key write" in window.investigation.chat.toPlainText()
    # A later question must not become another list item.
    window.investigation.chat.append("<b>You:</b> next question")
    assert "<li>next question" not in window.investigation.chat.toHtml()
    window.close()


def test_notification_shows_and_can_be_disabled(app, monkeypatch):
    monkeypatch.setattr(
        service, "load_settings", lambda: dict(service.DEFAULT_SETTINGS)
    )
    monkeypatch.setattr(service, "list_instances", lambda: [])
    monkeypatch.setattr(service, "list_profiles", lambda: [])
    monkeypatch.setattr(service, "app_policies", lambda: [])
    monkeypatch.setattr(service, "cache_entries", lambda: [])
    monkeypatch.setattr(service, "repair_cache_flags", lambda: 0)
    window = Window()
    _WINDOWS.append(window)
    shown = []
    monkeypatch.setattr(
        QSystemTrayIcon,
        "showMessage",
        lambda self, *args: shown.append(args),
    )

    window.notify("Analysis complete", "a.exe: safe")
    assert shown and shown[-1][0] == "Analysis complete"

    window.notify_finished = False
    window.notify("Sandbox finished", "a.exe: stopped")
    assert len(shown) == 1
    window.close()
