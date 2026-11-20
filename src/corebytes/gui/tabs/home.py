"""
Home tab: pick a file or command and start analysis or a sandbox run.
"""

import html
from pathlib import Path
from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from corebytes.config.configs import GUI_HOME_INTRO, GUI_HOME_PLACEHOLDER
from corebytes.gui import audit, formatting, service

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class HomeTab(QWidget):
    """
    First screen of the application.

    Args:
        window (Window): The main window that owns this tab and receives
            the start-analysis and start-sandbox callbacks.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        self.setAcceptDrops(True)
        layout = QVBoxLayout(self)

        layout.addWidget(QLabel("<h2>CoreBytes</h2>"))
        layout.addWidget(QLabel("Drop a file anywhere in this window to analyse it."))
        layout.addWidget(QLabel(GUI_HOME_INTRO))

        picker = QHBoxLayout()
        self.file_edit = QLineEdit()
        self.file_edit.setPlaceholderText(GUI_HOME_PLACEHOLDER)
        picker.addWidget(self.file_edit)
        browse = QPushButton("Browse …")
        browse.clicked.connect(self.pick_file)
        picker.addWidget(browse)
        layout.addLayout(picker)

        actions = QHBoxLayout()
        analyze = QPushButton("Analyse file")
        analyze.clicked.connect(self.window.start_analysis)
        actions.addWidget(analyze)
        detonate = QPushButton("Run in sandbox …")
        detonate.clicked.connect(self.window.start_sandbox)
        actions.addWidget(detonate)
        save_policy = QPushButton("Save app policy …")
        save_policy.clicked.connect(self.window.save_app_policy)
        actions.addWidget(save_policy)
        configure = QPushButton("Configure policy …")
        configure.clicked.connect(self.window.configure_policy)
        actions.addWidget(configure)
        layout.addLayout(actions)

        self.profile = QComboBox()
        self.profile.currentIndexChanged.connect(self.on_profile_changed)
        self.policy_effective = QLabel("Effective: —")
        layout.addWidget(QLabel("Profile for this run"))
        layout.addWidget(self.profile)
        layout.addWidget(self.policy_effective)
        self.populate_profiles()

        self.status = QLabel("No file selected.")
        layout.addWidget(self.status)
        self.last_result = QLabel("No result yet.")
        layout.addWidget(self.last_result)
        self.block_reason = QLabel("")
        self.block_reason.setWordWrap(True)
        layout.addWidget(self.block_reason)
        layout.addStretch(1)

    def pick_file(self) -> None:
        """
        Put the chosen path into the input field.


        """
        path, _ = QFileDialog.getOpenFileName(self, "Select a file to analyse")
        if path:
            self.file_edit.setText(path)
            audit.log_action("file_selected", file=path)
            self.window.status_message(f"Selected: {path}")

    def populate_profiles(self) -> None:
        """
        Reload the quick profile selector after a policy change.


        """
        current = self.profile.currentText()
        self.profile.clear()
        self.profile.addItem("(auto) — companion or intent default")
        for profile in service.list_profiles():
            self.profile.addItem(profile["name"])
        index = self.profile.findText(current)
        self.profile.setCurrentIndex(index if index >= 0 else 0)
        self.refresh_effective()

    def on_profile_changed(self, _index: int) -> None:
        """
        Log and display the effective policy after a selection change.

        Args:
            _index (int): The Qt combo index, unused.


        """
        selected = self.selected_profile()
        audit.log_action("home_profile_selected", profile=selected)
        self.refresh_effective()

    def refresh_effective(self) -> None:
        """
        Show the real values of the selected profile.


        """
        selected = self.selected_profile()
        if selected is None:
            self.policy_effective.setText(
                "Effective: companion policy or intent default"
            )
            return
        try:
            policy = service.policy_by_name(selected)
        except Exception as exc:
            self.policy_effective.setText(f"Effective: invalid profile ({exc})")
            return
        self.policy_effective.setText(
            f"Effective: intent={policy.intent}, network={policy.network}, "
            f"home={policy.home_mode}, trace={policy.trace}, timeout={policy.timeout}"
        )

    def selected_profile(self) -> str | None:
        """
        Return the profile chosen on Home.

        Returns:
            str | None: Profile name, or None for automatic resolution.

        """
        text = self.profile.currentText()
        return None if text.startswith("(auto)") else text

    def set_block_reason(self, reason: str) -> None:
        """
        Show why the sandbox stopped a sample, or clear the notice.

        Args:
            reason (str): The stop reason, or an empty string to clear it.


        """
        if reason:
            self.block_reason.setText(
                f"<b>Sandbox stop reason:</b> {html.escape(reason)}"
            )
            self.block_reason.setStyleSheet("color: #c62828; font-weight: bold;")
        else:
            self.block_reason.setText("")
            self.block_reason.setStyleSheet("")

    def set_result(self, text: str) -> None:
        """
        Show a short result summary on Home.

        Args:
            text (str): The line to display.


        """
        self.last_result.setText(text)
        color = formatting.verdict_color(text)
        self.last_result.setStyleSheet(f"color: {color}; font-weight: bold;")

    def dragEnterEvent(self, event) -> None:
        """
        Accept dragged local files.

        Args:
            event: The Qt drag event.


        """
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:
        """
        Analyse the first dropped file.

        Args:
            event: The Qt drop event.


        """
        urls = [url for url in event.mimeData().urls() if url.isLocalFile()]
        if not urls:
            return
        path = str(Path(urls[0].toLocalFile()))
        self.file_edit.setText(path)
        audit.log_action("file_dropped", file=path)
        event.acceptProposedAction()
        self.window.start_analysis()
