"""The Windows app-box backend: a resolved profile -> Sandboxie + Job Object.

This is the Windows twin of :mod:`corebytes.appbox.backend_linux`. It turns a
validated :class:`~corebytes.appbox.profile.Profile` into the pieces that launch
an everyday app confined on Windows, **least privilege** - nothing is granted
unless the profile asks for it - and it mirrors the Linux backend's split of
responsibilities so the two platforms share one shape (CLAUDE.md §9, the
cross-platform vision: same base, OS-specific hardenings, the user keeps power).

How the Linux layers map to Windows:

| Linux (backend_linux)              | Windows (here)                          |
|------------------------------------|-----------------------------------------|
| bubblewrap namespaces + fs view    | a persistent **Sandboxie-Plus box**     |
| cgroup v2 limits via the helper    | **Job Object** limits via the Windows helper |
| isolated/off network namespace     | Sandboxie ``NetworkAccess`` + WFP kernel wall |
| ``--bind`` read-write path         | ``OpenFilePath`` (write-through grant)  |
| ``--ro-bind`` read-only path       | ``ReadFilePath`` (read-only grant)      |
| cap-drop ALL                       | ``DropAdminRights`` (no admin token)    |

Two confinement layers live **outside** this module on purpose, exactly as on
Linux:

- **Resource limits** (memory/pids/cpu) are Job Object limits applied by the
  privileged Windows helper service, never by Sandboxie. :func:`job_object_limits`
  converts the profile's limits into the helper's units; the launch orchestrator
  (not built yet) assigns the boxed process to the Job Object.
- **Network allowlisting** is a layer the box settings here cannot express. Until
  the filtering layer exists, this backend **fails closed** on a profile that
  asks for it (an ``allowlist`` network mode), rather than quietly granting full
  network - the same stance the Linux backend takes.

This module is a *pure translation layer*: it builds settings, a command line and
a limit dict. It runs no subprocess and touches no real Sandboxie.ini, so it is
unit-tested on any OS; the parts that touch the live host (writing the box
section, assigning the Job Object, enforcing WFP) belong to the launcher and the
Windows helper, which are validated on the FlareVM lab guest.
"""

from __future__ import annotations

import re
from pathlib import Path, PureWindowsPath

from corebytes.appbox.profile import Profile
from corebytes.config.constants import APP_BOX_PREFIX, BOX_NAME_MAX, MIB

# The box-level line that blocks every outbound connection for a boxed process.
# Identical to the detonation backend's wall; for an app box it is written only
# when the profile's network mode is "off" (a persistent box keeps the line).
_NETWORK_BLOCK_LINE = "NetworkAccess=*,Block"


class AppBoxWindowsError(Exception):
    """A Windows app box cannot be built as the profile asks.

    Raised when a profile needs a confinement layer that is not yet available
    (so granting the app anyway would exceed the profile's intent). Always fatal:
    the box is not launched (fail closed), matching the Linux backend.
    """


def app_box_name(profile: Profile) -> str:
    """Derive the Sandboxie box name for an app-box profile.

    The driver's ``Box_IsValidName`` admits only ``A-Z a-z 0-9 _``; a profile
    name is already constrained to lowercase ascii/digits/``-``/``_``, so only
    ``-`` has to be rewritten. The name is prefixed (so app boxes never collide
    with detonation boxes) and capped at ``BOX_NAME_MAX``.

    Args:
        profile (Profile): The app box.

    Returns:
        str: A prefixed, section-name-safe box name, e.g. ``corebytesapp_vlc``.
    """
    safe = re.sub(r"[^A-Za-z0-9_]", "_", profile.name)
    budget = BOX_NAME_MAX - len(APP_BOX_PREFIX)
    return f"{APP_BOX_PREFIX}{safe[:budget].rstrip('_')}"


def box_settings(profile: Profile) -> list[str]:
    """Build the Sandboxie.ini box-section lines for a persistent app box.

    The lines describe a **persistent** box (no ``AutoDelete``: the app keeps its
    state across launches) that drops the admin token and, when the profile's
    network is off, raises the outbound wall. File-path grants translate the
    profile's declared paths into Sandboxie's write-through / read-only grants;
    everything else the app writes is virtualised into the box, never the real
    profile.

    Args:
        profile (Profile): The app box.

    Returns:
        list[str]: The ``[section]`` header followed by its setting lines, ready
        to be written into Sandboxie.ini by the launcher/helper.

    Raises:
        AppBoxWindowsError: The profile needs the network-allowlist layer, which
            is not built yet; refusing beats granting full network.
    """
    # Fail closed on anything we cannot confine as asked, before building -
    # exactly as the Linux backend refuses an allowlist it cannot enforce.
    if profile.network.mode == "allowlist":
        raise AppBoxWindowsError(
            "network mode 'allowlist' needs the Windows filtering layer, which "
            "is not built yet; refusing to grant full network instead"
        )

    lines = [
        f"[{app_box_name(profile)}]",
        # Enabled=y must lead the section or the driver rejects the box.
        "Enabled=y",
        f"BoxNameTitle=CoreBytes - {profile.display_name}",
        # Least privilege: the boxed app runs without the admin token. The user
        # keeps power over the box; the instance does not get the host's.
        "DropAdminRights=y",
    ]
    # A persistent app box deliberately has NO AutoDelete: its state survives.
    if profile.network.mode == "off":
        # Block outbound traffic at the box level. WFP kernel enforcement is a
        # global switch the launcher/helper ensures (so the wall is not a
        # bypassable user-mode hook) - the same requirement as detonation.
        lines.append(_NETWORK_BLOCK_LINE)

    # Write-through grants: the real host paths the box may read and write (e.g.
    # a media or vault folder the user chose). The box home itself is native to
    # Sandboxie (the box copy folder), so there is nothing to bind for it.
    for path in profile.filesystem.read_write:
        lines.append(f"OpenFilePath={_win_path(path)}")
    # Read-only grants: host paths the box may read but not write.
    for path in profile.filesystem.read_only:
        lines.append(f"ReadFilePath={_win_path(path)}")
    return lines


def build_start_command(
    start_exe: Path, profile: Profile, argv: list[str] | None = None
) -> list[str]:
    """Build the Sandboxie ``Start.exe`` command that launches the boxed app.

    Mirrors the detonation backend's launcher contract: ``Start.exe`` is invoked
    directly (no ``cmd`` wrapper, which deadlocks the boxed console) with
    ``/box:<name>`` and ``/silent``; there is deliberately no ``/wait``.

    Args:
        start_exe (Path): The resolved ``Start.exe`` path.
        profile (Profile): The app box (its ``binary`` is launched).
        argv (list[str] | None): Extra arguments passed to the app.

    Returns:
        list[str]: The spawning command, ready for ``Popen`` on Windows.
    """
    return [
        str(start_exe),
        f"/box:{app_box_name(profile)}",
        "/silent",
        profile.binary,
        *(argv or []),
    ]


def job_object_limits(profile: Profile) -> dict[str, int]:
    """Convert a profile's limits to the Windows helper's Job Object units.

    The Windows twin of :func:`corebytes.appbox.backend_linux.helper_limits`.
    The privileged Windows helper applies these to the boxed process's Job
    Object (``JobMemoryLimit``, ``ActiveProcessLimit`` and a CPU rate cap);
    Sandboxie never enforces resource limits, just as bubblewrap never does.

    Args:
        profile (Profile): The app box.

    Returns:
        dict[str, int]: ``memory_bytes`` / ``active_process_limit`` /
        ``cpu_percent`` for the helper's ``set_limits`` on Windows.
    """
    return {
        "memory_bytes": profile.limits.memory_mb * MIB,
        # Job Objects cap the number of *active processes*, the closest analogue
        # to a cgroup pids.max.
        "active_process_limit": profile.limits.pids,
        "cpu_percent": profile.limits.cpu_percent,
    }


def _win_path(path: Path) -> str:
    """Render a resolved profile path the way Sandboxie.ini expects it.

    Profile paths are validated and resolved by the loader. On Windows that is
    already a native path; this keeps the backslash spelling Sandboxie's parser
    reads and is also safe to unit-test on a POSIX host (it just normalises the
    separators of whatever absolute path the profile carried).

    Args:
        path (Path): A resolved profile path.

    Returns:
        str: The path with Windows separators.
    """
    return str(PureWindowsPath(path))
