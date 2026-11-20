"""
Settings tab: GUI defaults, AI model and API keys.
"""

from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from corebytes.config.configs import GUI_THEMES
from corebytes.config.env import Env

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class SettingsTab(QWidget):
    """
    Preferences shared with the CLI through the user ``.env``.

    Args:
        window (Window): The main window that owns this tab.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.use_osint = QCheckBox("Enable reputation lookups by default")
        self.use_dynamic = QCheckBox("Enable Hybrid Analysis by default")
        self.start_tray = QCheckBox("Start minimized to the system tray")
        self.notify_finished = QCheckBox("Notify when analysis or sandbox finishes")
        self.model = QLineEdit()
        self.theme = QComboBox()
        self.theme.addItems(GUI_THEMES)
        form.addRow(self.use_osint)
        form.addRow(self.use_dynamic)
        form.addRow(self.start_tray)
        form.addRow(self.notify_finished)
        form.addRow("AI model", self.model)
        form.addRow("Theme", self.theme)

        env = Env()
        self.vt_key = QLineEdit(env.get_env_key("VIRUSTOTAL_API_KEY"))
        self.vt_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.ha_key = QLineEdit(env.get_env_key("HYBRID_ANALYSIS_API_KEY"))
        self.ha_key.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("VirusTotal key", self.vt_key)
        form.addRow("Hybrid Analysis key", self.ha_key)
        layout.addLayout(form)

        save = QPushButton("Save settings")
        save.clicked.connect(self.window.save_settings)
        layout.addWidget(save)
        layout.addStretch(1)
