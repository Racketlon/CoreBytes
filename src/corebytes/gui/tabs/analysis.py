"""
Analysis tab: stage options, live output and the last report.
"""

from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class AnalysisTab(QWidget):
    """
    Controls and results for one analysis run.

    The policy for a detonation is chosen on Home; this tab only holds the
    analysis stages. The analysis cache is always on and has no switch.

    Args:
        window (Window): The main window that owns this tab.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        layout = QVBoxLayout(self)

        options = QGroupBox("Analysis stages")
        form = QFormLayout(options)
        self.osint = QCheckBox("VirusTotal reputation (needs internet + API key)")
        self.dynamic = QCheckBox("Hybrid Analysis (needs internet + API key)")
        form.addRow(self.osint)
        form.addRow(self.dynamic)
        layout.addWidget(options)

        actions = QHBoxLayout()
        run = QPushButton("Run analysis")
        run.clicked.connect(self.window.start_analysis)
        actions.addWidget(run)
        self.stop = QPushButton("Stop")
        self.stop.setEnabled(False)
        self.stop.clicked.connect(self.window.stop_analysis)
        actions.addWidget(self.stop)
        layout.addLayout(actions)

        layout.addWidget(QLabel("Live output"))
        self.log = QTextBrowser()
        self.log.setMinimumHeight(140)
        layout.addWidget(self.log)

        layout.addWidget(QLabel("Result"))
        self.result = QTextBrowser()
        layout.addWidget(self.result)

    def options(self) -> dict:
        """
        Read the stage checkboxes into service keyword arguments.

        Returns:
            dict: The ``use_osint`` and ``use_dynamic`` flags. Caching is
                always enabled and is not exposed here.

        """
        return {
            "use_osint": self.osint.isChecked(),
            "use_dynamic": self.dynamic.isChecked(),
        }
