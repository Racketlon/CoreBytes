"""
Light and dark palettes for the CoreBytes desktop app.

The widget layout/style sheet is identical for every theme. Only the palette
colours differ, so switching to/from ``system`` cannot change the layout.
"""

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from corebytes.gui import audit

# One shared style sheet for all themes; colours come from the palette.
_STYLE_SHEET = (
    "QMainWindow { background: palette(window); }"
    "QTabWidget::pane { border: 1px solid palette(mid); border-radius: 6px; "
    "top-margin: 4px; }"
    "QTabBar::tab { padding: 8px 16px; border: 1px solid palette(mid); "
    "border-radius: 6px; margin: 2px; }"
    "QTabBar::tab:selected { background: palette(highlight); "
    "color: palette(highlightedText); font-weight: bold; }"
    "QGroupBox { border: 1px solid palette(mid); border-radius: 6px; "
    "margin-top: 10px; padding: 8px; font-weight: bold; }"
    "QTextBrowser, QLineEdit, QListWidget { "
    "border: 1px solid palette(mid); border-radius: 4px; padding: 5px; "
    "selection-background-color: palette(highlight); }"
    "QTableWidget { border: 1px solid palette(mid); border-radius: 4px; "
    "gridline-color: palette(mid); }"
    "QHeaderView::section { background: palette(button); "
    "border: 1px solid palette(mid); padding: 5px; font-weight: bold; }"
    "QPushButton { border: 1px solid palette(mid); border-radius: 5px; "
    "padding: 6px 12px; background: palette(button); }"
    "QPushButton:hover { background: palette(highlight); "
    "color: palette(highlightedText); }"
    "QPushButton:disabled { color: palette(placeholder-text); }"
    "QStatusBar { border-top: 1px solid palette(mid); }"
)


def apply_theme(app: QApplication, theme: str) -> None:
    """
    Apply one of the configured themes to the whole application.

    The style sheet is the same for every theme; ``system`` keeps the
    platform palette (which follows the OS light/dark setting), while
    ``light`` and ``dark`` only override the palette colours.

    Args:
        app (QApplication): The running Qt application.
        theme (str): system, light or dark.


    """
    audit.log_action("theme_applied", theme=theme)
    app.setStyle("Fusion")
    if theme == "system":
        app.setPalette(QPalette())
    else:
        palette = QPalette()
        if theme == "dark":
            window = QColor("#1e1e24")
            base = QColor("#25252d")
            text = QColor("#e8e8ef")
            muted = QColor("#a8a8b8")
            accent = QColor("#5b9dd9")
        else:
            window = QColor("#f4f4f8")
            base = QColor("#ffffff")
            text = QColor("#20202a")
            muted = QColor("#5d5d70")
            accent = QColor("#2b6cb0")

        palette.setColor(QPalette.ColorRole.Window, window)
        palette.setColor(QPalette.ColorRole.WindowText, text)
        palette.setColor(QPalette.ColorRole.Base, base)
        palette.setColor(QPalette.ColorRole.AlternateBase, window)
        palette.setColor(QPalette.ColorRole.Text, text)
        palette.setColor(QPalette.ColorRole.Button, window)
        palette.setColor(QPalette.ColorRole.ButtonText, text)
        palette.setColor(QPalette.ColorRole.Highlight, accent)
        palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
        palette.setColor(QPalette.ColorRole.PlaceholderText, muted)
        palette.setColor(
            QPalette.ColorGroup.Disabled, QPalette.ColorRole.WindowText, muted
        )
        app.setPalette(palette)
    app.setStyleSheet(_STYLE_SHEET)
