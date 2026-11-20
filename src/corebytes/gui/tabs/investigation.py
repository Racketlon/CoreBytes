"""
AI Investigation tab: ask about the facts of the last analysis.
"""

from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class InvestigationTab(QWidget):
    """
    Grounded follow-up questions about one analysis.

    Args:
        window (Window): The main window that owns this tab.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel(
                "Ask about the collected facts. The model explains; it never "
                "changes the verdict."
            )
        )
        self.context_label = QLabel("No analysis in this session yet.")
        layout.addWidget(self.context_label)
        self.chat = QTextBrowser()
        layout.addWidget(self.chat)
        ask = QHBoxLayout()
        self.question = QLineEdit()
        self.question.setPlaceholderText("What does this behaviour mean?")
        self.question.returnPressed.connect(self.window.ask_ai)
        ask.addWidget(self.question)
        send = QPushButton("Ask")
        send.clicked.connect(self.window.ask_ai)
        ask.addWidget(send)
        layout.addLayout(ask)
