"""
Processes tab: background instances behind ps, check and kill.
"""

from typing import TYPE_CHECKING

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from corebytes.gui import audit, formatting

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class ProcessesTab(QWidget):
    """
    Table of detached sandbox instances.

    Args:
        window (Window): The main window that owns this tab.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        layout = QVBoxLayout(self)
        buttons = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.window.refresh_processes)
        buttons.addWidget(refresh)
        check = QPushButton("Check selected")
        check.clicked.connect(self.window.check_process)
        buttons.addWidget(check)
        kill = QPushButton("Stop selected")
        kill.clicked.connect(self.window.kill_process)
        buttons.addWidget(kill)
        self.cleanup_button = QPushButton("Cleanup")
        self.cleanup_button.clicked.connect(self.window.cleanup_processes)
        buttons.addWidget(self.cleanup_button)
        layout.addLayout(buttons)

        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter: app, status, PID, reason or file …")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.apply_filter)
        self.search.editingFinished.connect(
            lambda: audit.log_action("processes_filter", text=self.search.text())
        )
        layout.addWidget(self.search)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["App", "Status", "PID", "Reason", "File"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)

        self.selection_label = QLabel("Select an instance to see its full details.")
        layout.addWidget(self.selection_label)
        self.table.itemSelectionChanged.connect(self.on_selection_changed)

        layout.addWidget(QLabel("Last run / evidence"))
        self.detail = QTextBrowser()
        self.detail.setMinimumHeight(180)
        layout.addWidget(self.detail)

        self.result = None
        self.result_text = ""
        self.run_details: dict[str, str] = {}

    def apply_filter(self, text: str) -> None:
        """
        Hide rows that do not contain the filter text in any column.

        Rows are only hidden, never removed, so selected instances keep
        working and a cleared filter restores the full table.

        Args:
            text (str): Case-insensitive substring to search for.


        """
        needle = text.strip().casefold()
        table = self.table
        for row in range(table.rowCount()):
            match = not needle or any(
                needle in (cell.text().casefold() if cell else "")
                for cell in (
                    table.item(row, column) for column in range(table.columnCount())
                )
            )
            table.setRowHidden(row, not match)

    def upsert_run(
        self, name: str, status: str, reason: str, file: str, details: str = ""
    ) -> None:
        """
        Show a foreground GUI run in the instance table.

        Args:
            name (str): Sample or command name.
            status (str): running, stopped, timedout or completed.
            reason (str): The stop reason, if any.
            file (str): Full target path.
            details (str): Full report text to show when the row is selected.


        """
        table = self.table
        row = next(
            (
                i
                for i in range(table.rowCount())
                if table.item(i, 0) is not None and table.item(i, 0).text() == name
            ),
            None,
        )
        if row is None:
            table.insertRow(0)
            row = 0
        values = (name, status, "-", reason, file)
        for column, value in enumerate(values):
            cell = QTableWidgetItem(value)
            if column == 1:
                cell.setForeground(QColor(formatting.status_color(status)))
            table.setItem(row, column, cell)
        if details:
            self.run_details[name] = details
        self.apply_filter(self.search.text())

    def set_pid(self, name: str, pid: int) -> None:
        """
        Show a live sample PID in the Processes table.

        Args:
            name (str): Sample name shown in column 0.
            pid (int): The process id discovered in the trace.


        """
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is not None and item.text() == name:
                cell = self.table.item(row, 2)
                if cell is None:
                    cell = QTableWidgetItem("")
                    self.table.setItem(row, 2, cell)
                cell.setText(str(pid))
                return

    def on_selection_changed(self) -> None:
        """
        Show the full record of the row the user just clicked.

        Known foreground runs are shown immediately; registered background
        instances are loaded through the window's check service.


        """
        name = self.window.selected_instance()
        if not name:
            self.selection_label.setText("Select an instance to see its full details.")
            return
        status = ""
        row_item = self.table.item(
            self.table.selectionModel().selectedRows()[0].row(), 1
        )
        if row_item:
            status = row_item.text()
        reason = ""
        reason_item = self.table.item(
            self.table.selectionModel().selectedRows()[0].row(), 3
        )
        if reason_item:
            reason = reason_item.text()
        self.selection_label.setText(
            f"{name} — {status}: {reason or 'no reason recorded'}"
        )
        cached = self.run_details.get(name)
        if cached:
            self.show_detail(cached)
        else:
            self.window.check_process()

    def show_detail(self, text: str) -> None:
        """
        Show a check result beneath the last sandbox report.

        The sandbox report stays visible; a check never wipes the stop reason.

        Args:
            text (str): Ready-to-read status or result lines.


        """
        base = self.result_text.rstrip()
        shown = f"{base}\n\n--- instance check ---\n{text}" if base else text
        self.detail.setPlainText(shown)
        audit.log_action("processes_detail_shown", text=text[:1200])

    def show_result(self, report) -> None:
        """
        Render the sandbox result of the last foreground run.

        Args:
            report (AnalysisReport): The result from the sandbox service.


        """
        self.result = report
        sandbox = report.sandbox
        if sandbox is None:
            self.detail.setPlainText("No sandbox run in this session yet.")
            return
        lines = [
            f"file: {report.path}",
            f"backend: {sandbox.backend}",
            f"exit code: {sandbox.exit_code}",
            f"stopped: {sandbox.stopped}",
            f"timed out: {sandbox.timed_out}",
            f"duration: {sandbox.duration_seconds}s",
            f"honeypots planted: {sandbox.honeypots_planted}",
        ]
        if report.findings:
            lines += ["", "findings:", *[f"- {item}" for item in report.findings]]
        lines += ["", "--- trace tail ---", sandbox.trace or "(no trace)"]
        shown = "\n".join(lines)
        self.result_text = shown
        self.detail.setPlainText(shown)
        audit.log_action("processes_result_shown", text=shown[:1200])
