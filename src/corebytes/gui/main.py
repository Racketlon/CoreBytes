"""
CoreBytes GUI Main
"""

import os
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import (
    QApplication,
    QLabel,
    QMainWindow,
    QMenu,
    QSystemTrayIcon,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)


def resource_path(relative_path):
    """Get absolute path to resource, works for dev and for PyInstaller"""
    try:
        # PyInstaller creates a temp folder and stores path in _MEIPASS
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")

    return os.path.join(base_path, relative_path)


class Tabs(QWidget):
    def __init__(self, title: str):
        super().__init__()

        # Variables
        self._favorite = False

        # Add a label to tab
        self.label = QLabel(f'This is tab "{title}"')
        self.label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        # Add label to widget
        self.vbox = QVBoxLayout()
        self.vbox.addWidget(self.label)
        self.setLayout(self.vbox)


class Window(QMainWindow):
    def __init__(self):
        super().__init__()

        # Set window size and title
        self.resize(500, 300)
        self.setWindowTitle("CoreBytes")

        # Create tab widget
        # https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QTabWidget.html
        self.tabs = QTabWidget()

        # Set tabs properties before creating tabs
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)

        # Created and add tabs
        self.tabs.addTab(Tabs("Dashboard"), "Dashboard")
        self.tabs.addTab(Tabs("Malware Analysis"), "Malware Analysis")
        self.tabs.addTab(Tabs("Settings"), "Settings")

        # Set slots
        self.tabs.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

        # Set central widget
        self.setCentralWidget(self.tabs)

        # Set window icon
        logo_path = resource_path(os.path.join("Logo", "Logo.png"))
        icon = QIcon(logo_path)
        self.setWindowIcon(icon)

        # Create system tray icon with menu
        # https://doc.qt.io/qtforpython/PySide6/QtWidgets/QSystemTrayIcon.html
        self.tray_icon = QSystemTrayIcon(icon, self)
        self.tray_icon.activated.connect(self.on_tray_icon_activated)

        # Create menu
        self._menu = QMenu()
        btn_quit = QAction("Quit", self)
        btn_quit.triggered.connect(QApplication.quit)
        self._menu.addAction(btn_quit)
        self.tray_icon.setContextMenu(self._menu)

        # Make system tray icon visible
        self.tray_icon.show()

    def on_tray_icon_activated(self, reason):
        # reason == QSystemTrayIcon.Trigger (left click) or QSystemTrayIcon.DoubleClick
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.show()
            self.activateWindow()
            self.raise_()


def main_app():
    app = QApplication(sys.argv)

    # Keep application running when all windows are closed
    app.setQuitOnLastWindowClosed(False)

    window = Window()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main_app()
