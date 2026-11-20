"""
The GUI tabs: one module per tab, wired together in ``gui/main.py``.

Every tab is a plain QWidget that receives the main window as its owner and
calls back into it for work. Keeping each tab in its own module makes the
shell extendable without growing a single large file.

Regular package on purpose: an implicit namespace package breaks submodule
re-exports under PyInstaller's frozen importer. The modules have no import
dependencies on each other, so their order here is alphabetical.
"""

from corebytes.gui.tabs import analysis
from corebytes.gui.tabs import cache
from corebytes.gui.tabs import help
from corebytes.gui.tabs import home
from corebytes.gui.tabs import investigation
from corebytes.gui.tabs import policies
from corebytes.gui.tabs import policy
from corebytes.gui.tabs import policy_dialog
from corebytes.gui.tabs import processes
from corebytes.gui.tabs import report
from corebytes.gui.tabs import settings

__all__ = [
    "analysis",
    "cache",
    "help",
    "home",
    "investigation",
    "policies",
    "policy",
    "policy_dialog",
    "processes",
    "report",
    "settings",
]
