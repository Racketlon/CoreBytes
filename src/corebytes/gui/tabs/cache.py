"""
Cache tab: inspect and delete stored analysis results.
"""

from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from corebytes.gui import audit, service


class CacheTab(QWidget):
    """
    Read-only list of cached verdicts with delete controls.

    The cache itself is always enabled; this tab only manages the stored
    results. All writes go through the shared ``AnalysisCache``, so the
    file stays owner-only and fails safe like the CLI cache.



    """

    def __init__(self):
        """ """
        super().__init__()
        layout = QVBoxLayout(self)

        self.summary = QLabel("")
        layout.addWidget(self.summary)

        buttons = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        buttons.addWidget(refresh)
        remove = QPushButton("Remove selected")
        remove.clicked.connect(self.remove_selected)
        buttons.addWidget(remove)
        clear = QPushButton("Clear cache")
        clear.clicked.connect(self.clear)
        buttons.addWidget(clear)
        layout.addLayout(buttons)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["File", "SHA-256", "Size", "Analysed", "Stages", "Blocked"]
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)

        layout.addWidget(
            QLabel(
                "The analysis cache is always on: it remembers verdicts for "
                "files CoreBytes already checked. Deleting an entry forces a "
                "fresh analysis the next time that file is checked."
            )
        )

        self.refresh()

    def refresh(self) -> None:
        """
        Reload the list from the shared cache store.


        """
        entries = service.cache_entries()
        self.table.setRowCount(len(entries))
        for row, item in enumerate(entries):
            values = (
                item["file"],
                item["digest"][:16] + "…",
                f"{item['size']:,}",
                item["analyzed_at"],
                item["stages"],
                "yes" if item["blocked"] else "no",
            )
            for column, value in enumerate(values):
                cell = QTableWidgetItem(value)
                cell.setToolTip(item["digest"] if column == 1 else value)
                self.table.setItem(row, column, cell)
        self.summary.setText(f"{len(entries)} cached result(s).")
        audit.log_action("cache_shown", count=len(entries))

    def selected_entry(self) -> tuple[str, str] | None:
        """
        Return the file name and full SHA-256 of the selected row.

        Returns:
            tuple[str, str] | None: (file name, digest), or None.

        """
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return None
        row = rows[0].row()
        name_item = self.table.item(row, 0)
        digest_item = self.table.item(row, 1)
        if name_item is None or digest_item is None:
            return None
        return name_item.text(), digest_item.toolTip()

    def remove_selected(self) -> None:
        """
        Delete the selected entry after confirmation, naming the file.


        """
        entry = self.selected_entry()
        if not entry:
            return
        file_name, digest = entry
        answer = QMessageBox.question(
            self,
            "Remove cache entry",
            f"Remove cached result for '{file_name}'?\n\n"
            "The file will be analysed again the next time you check it.",
        )
        if answer != QMessageBox.StandardButton.Yes:
            audit.log_action("cache_remove_cancelled", file=file_name)
            return
        removed = service.remove_cache_entry(digest)
        audit.log_action("cache_remove", file=file_name, removed=removed)
        self.refresh()

    def clear(self) -> None:
        """
        Delete every cached entry after confirmation.


        """
        answer = QMessageBox.question(
            self,
            "Clear cache",
            "Remove all cached results? Every file will be analysed again.",
        )
        if answer != QMessageBox.StandardButton.Yes:
            audit.log_action("cache_clear_cancelled")
            return
        count = service.clear_cache()
        audit.log_action("cache_cleared", count=count)
        self.refresh()
        QMessageBox.information(self, "CoreBytes", f"Removed {count} cached result(s).")
