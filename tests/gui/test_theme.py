"""
All configured themes must apply without a Qt error.
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication

from corebytes.config.configs import GUI_THEMES
from corebytes.gui.theme import apply_theme


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


def test_all_themes_apply(app):
    for name in GUI_THEMES:
        apply_theme(app, name)
    apply_theme(app, "system")
