"""Advisory host checks for the Linux app-box launcher.

An app box relies on bubblewrap creating an unprivileged user namespace. Some
hosts restrict that - most commonly Ubuntu 23.10+ with
``kernel.apparmor_restrict_unprivileged_userns=1`` and no AppArmor profile for
bwrap, or a Debian kernel with ``kernel.unprivileged_userns_clone=0``. There the
box **fails closed** (it never runs unconfined - that is correct), but bwrap's
raw error ("setting up uid map: Permission denied") does not tell the user why.

This module turns that into one clear, actionable hint. It is deliberately
**advisory only**: it never blocks a launch, because the restriction can be
lifted in ways we cannot fully detect (a setuid bwrap, or a bwrap AppArmor
profile), and refusing a setup that would actually work would be its own bug.
The real safety guarantee stays with bwrap and the helper, not with this check.
"""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

# Kernel knobs that gate unprivileged user namespaces. Fixed OS paths, so they
# live here next to the code that reads them rather than in the tunable config.
_APPARMOR_USERNS_SYSCTL = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
_USERNS_CLONE_SYSCTL = Path("/proc/sys/kernel/unprivileged_userns_clone")

_HINT = (
    "This host restricts unprivileged user namespaces, which app boxes need, so "
    "the box will fail to start (it is never run unconfined). To fix it, either:\n"
    "  - install an AppArmor profile that allows bwrap's user namespace (the "
    "safe fix on Ubuntu 23.10+), or\n"
    "  - make bwrap setuid-root (sudo chmod u+s $(command -v bwrap)), or\n"
    "  - as a last resort, relax the kernel knob (less safe, host-wide):\n"
    "      sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0\n"
    "      # or, on Debian: sudo sysctl kernel.unprivileged_userns_clone=1"
)


def _reads_one(path: Path) -> str | None:
    """Read a single-line sysctl value, or None if it is absent/unreadable.

    Args:
        path (Path): The ``/proc/sys`` file to read.

    Returns:
        str | None: The stripped value, or None when the knob does not exist on
        this kernel (then it imposes no restriction we need to warn about).
    """
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _bwrap_is_setuid(bwrap_path: str | None) -> bool:
    """Report whether the bwrap binary is setuid-root (which bypasses the cap).

    Args:
        bwrap_path (str | None): Path to the bwrap binary, or None if not found.

    Returns:
        bool: True if bwrap exists and has the setuid bit; a setuid bwrap can
        create the namespace even when unprivileged userns is restricted, so no
        hint is warranted.
    """
    if not bwrap_path:
        return False
    try:
        return bool(os.stat(bwrap_path).st_mode & stat.S_ISUID)
    except OSError:
        return False


def userns_restriction_hint(
    *,
    apparmor_sysctl: Path = _APPARMOR_USERNS_SYSCTL,
    clone_sysctl: Path = _USERNS_CLONE_SYSCTL,
    bwrap_path: str | None = "",
) -> str | None:
    """Return a human hint if this host likely blocks app-box user namespaces.

    Args:
        apparmor_sysctl (Path): The AppArmor userns-restriction knob (injected
            for tests).
        clone_sysctl (Path): The Debian ``unprivileged_userns_clone`` knob
            (injected for tests).
        bwrap_path (str | None): The bwrap binary path; the empty-string default
            means "look it up" (pass an explicit path or None in tests).

    Returns:
        str | None: A multi-line hint when a restriction is detected and bwrap
        is not setuid, otherwise None. Advisory only - the caller prints it, it
        never changes whether a launch proceeds.
    """
    resolved = shutil.which("bwrap") if bwrap_path == "" else bwrap_path
    # A setuid bwrap sidesteps the restriction entirely: no hint needed.
    if _bwrap_is_setuid(resolved):
        return None

    apparmor = _reads_one(apparmor_sysctl)
    clone = _reads_one(clone_sysctl)
    # AppArmor restriction active (value >= 1), or userns clone disabled (== 0).
    restricted = (apparmor is not None and apparmor != "0") or clone == "0"
    return _HINT if restricted else None
