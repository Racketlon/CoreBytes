"""
Report tab: the full result of the last analysis, ready to export.
"""

from pathlib import Path

from PySide6.QtGui import QPalette
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QMessageBox,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from corebytes.gui import audit, formatting


class ReportTab(QWidget):
    """
    Show and export the last analysis report.



    """

    def __init__(self):
        """ """
        super().__init__()
        self.report = None
        layout = QVBoxLayout(self)
        self.text = QTextBrowser()
        self.text.setPlainText("No analysis yet.")
        layout.addWidget(self.text)

        self.show_fp = QPushButton("Show false positives")
        self.show_fp.setCheckable(True)
        self.show_fp.setToolTip(
            "Reveal indicator blocks the CLI suppresses as decoding noise."
        )
        self.show_fp.toggled.connect(self.on_toggle_false_positives)
        layout.addWidget(self.show_fp)

        actions = QHBoxLayout()
        copy = QPushButton("Copy report")
        copy.clicked.connect(self.copy_report)
        actions.addWidget(copy)
        save = QPushButton("Save as …")
        save.clicked.connect(self.save_report)
        actions.addWidget(save)
        layout.addLayout(actions)

    def render(self, report) -> None:
        """
        Render one AnalysisReport as a styled, scrollable HTML report.

        Copy and Save still use the plain-text representation of the pane.

        Args:
            report (AnalysisReport): The result to show.


        """
        self.report = report
        self.refresh()
        audit.log_action(
            "report_shown",
            file=report.path,
            length=len(self.text.toPlainText()),
        )

    def refresh(self) -> None:
        """
        Re-render the current report, e.g. after a theme change.


        """
        if self.report is None:
            return
        self.text.setHtml(
            formatting.report_html(
                self.report, self.show_fp.isChecked(), self._label_color()
            )
        )

    def _label_color(self) -> str:
        """
        Text colour from the active palette, so labels stay visible in both
        dark and light (including 'system' following light mode) themes.

        Returns:
            str: Hex colour for bold report labels.

        """
        return QApplication.palette().color(QPalette.ColorRole.Text).name()

    def on_toggle_false_positives(self, checked: bool) -> None:
        """
        Re-render the current report with or without suppressed indicators.

        Args:
            checked (bool): True to reveal the raw false-positive values.


        """
        self.show_fp.setText(
            "Hide false positives" if checked else "Show false positives"
        )
        if self.report is None:
            return
        self.text.setHtml(
            formatting.report_html(self.report, checked, self._label_color())
        )
        audit.log_action("false_positives_toggled", shown=checked)

    def copy_report(self) -> None:
        """
        Copy the visible report to the clipboard.


        """
        QApplication.clipboard().setText(self.text.toPlainText())
        audit.log_action("report_copied")

    def save_report(self) -> None:
        """
        Save the visible report as a text file.


        """
        if self.report is None:
            return
        default = Path(self.report.path).stem + "-report.txt"
        path, _ = QFileDialog.getSaveFileName(self, "Save report", default, "*.txt")
        if not path:
            return
        try:
            Path(path).write_text(self.text.toPlainText(), encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, "CoreBytes", f"Could not save report: {exc}")
            return
        audit.log_action("report_saved", file=path)
