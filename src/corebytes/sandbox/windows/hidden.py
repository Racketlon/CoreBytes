"""
Hide the helper processes the Windows sandbox polls on every tick.
"""

import os
import subprocess

from corebytes.config.constants import NO_WINDOW_FLAGS


def hidden_startupinfo():
    """
    Build STARTUPINFO that hides a Windows helper window.

    Returns:
        subprocess.STARTUPINFO | None: The startup info on Windows, None
            everywhere else.

    """
    if os.name != "nt":
        return None
    info = subprocess.STARTUPINFO()
    info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 0
    return info


def hidden_kwargs() -> dict:
    """
    Collect the subprocess keywords that keep helper windows invisible.

    Returns:
        dict: ``creationflags`` and ``startupinfo`` for subprocess calls.

    """
    return {
        "creationflags": NO_WINDOW_FLAGS,
        "startupinfo": hidden_startupinfo(),
    }
