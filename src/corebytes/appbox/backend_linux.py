"""The Linux app-box backend: a resolved profile -> a bubblewrap command line.

This turns a validated :class:`~corebytes.appbox.profile.Profile` into the
bubblewrap argv that launches the app confined. Like the malware-analysis
backend it uses rootless bubblewrap (unprivileged user namespaces, no setuid
binary) for namespaces and the filesystem view, but it builds from the profile's
*declared* grants rather than an analysis policy, and it is **least privilege**:
nothing is exposed unless the profile asks for it.

Two confinement layers live elsewhere on purpose:

- **Resource limits** (memory/pids/cpu) are cgroup v2 limits, applied by the
  privileged helper, never by bubblewrap. :func:`helper_limits` converts the
  profile's limits into the helper's units; the launch orchestrator calls
  ``HelperClient.start_sandbox`` with them and places the bwrap process in the
  cgroup.
- **Landlock** and **network allowlisting** are additional layers this argv
  cannot express. Until they are built, this backend **fails closed** on a
  profile that needs them (an ``allowlist`` network mode) rather than quietly
  granting more than the profile intends.
"""

from __future__ import annotations

import os
from pathlib import Path

from corebytes.appbox.profile import Profile
from corebytes.config.constants import BOX_HOSTNAME, BOXES_DIR, MIB, RUNTIME_DIR

# Read-only host paths every GUI app needs to start. Kept deliberately small;
# a profile adds anything else it needs through filesystem.read_only.
_RUNTIME_READONLY = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc/alternatives",
    "/etc/fonts",
    "/etc/ssl",
    "/etc/resolv.conf",
    "/etc/machine-id",
    "/sys/dev",
    "/sys/devices",
)


class AppBoxError(Exception):
    """An app box cannot be built as the profile asks.

    Raised when a profile needs a confinement layer that is not yet available
    (so granting the app anyway would exceed the profile's intent). It is always
    fatal: the box is not launched (fail closed).
    """


def box_home(profile: Profile, root: Path = BOXES_DIR) -> Path:
    """Return (and create) the box's persistent home directory on the host.

    Args:
        profile (Profile): The app box.
        root (Path): The boxes root. Defaults to ``BOXES_DIR``.

    Returns:
        Path: ``<root>/<name>/home``, created 0700 if absent, so the box's
        writes land here and never in the real home folder.
    """
    home = root / profile.name / "home"
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    return home


def helper_limits(profile: Profile) -> dict[str, int]:
    """Convert a profile's limits to the helper's cgroup units.

    Args:
        profile (Profile): The app box.

    Returns:
        dict[str, int]: ``memory_bytes`` / ``pids`` / ``cpu_percent`` ready to
        pass to ``HelperClient.start_sandbox``.
    """
    return {
        "memory_bytes": profile.limits.memory_mb * MIB,
        "pids": profile.limits.pids,
        "cpu_percent": profile.limits.cpu_percent,
    }


def in_box_home(profile: Profile) -> str:
    """The home path *inside* the box (where the host box home is bound)."""
    return f"/home/{profile.name}"


def build_bwrap_command(
    profile: Profile,
    argv: list[str] | None = None,
    *,
    root: Path = BOXES_DIR,
    seccomp_path: str | None = None,
    dbus_socket: str | None = None,
) -> list[str]:
    """Build the full bubblewrap command line for an app-box profile.

    Starts from a fresh, locked-down set of namespaces and a private home, then
    adds only the grants the profile declares.

    Args:
        profile (Profile): The validated app-box profile.
        argv (list[str] | None): Extra arguments for the app's binary.
        root (Path): The boxes root (injected for tests). Defaults to
            ``BOXES_DIR``.
        seccomp_path (str | None): Path to a compiled BPF filter; when given,
            ``--seccomp @SECCOMP_FD@`` is added (the launcher substitutes the fd).
        dbus_socket (str | None): Path to a filtered D-Bus socket (from
            ``xdg-dbus-proxy``); bound only when the profile names D-Bus
            services.

    Returns:
        list[str]: The complete bwrap command line.

    Raises:
        AppBoxError: The profile needs a layer not yet available (an
            ``allowlist`` network mode), so building it would over-grant.
    """
    # Fail closed on anything we cannot confine as asked, before building.
    if profile.network.mode == "allowlist":
        raise AppBoxError(
            "network mode 'allowlist' needs the filtering proxy, which is not "
            "built yet; refusing to grant full network instead"
        )

    home_host = box_home(profile, root)
    home_view = in_box_home(profile)

    command = [
        "bwrap",
        "--unshare-all",
        "--unshare-user",
        "--die-with-parent",
        "--new-session",
        # A new UTS namespace (via --unshare-all) still inherits the host's
        # hostname; set a neutral one so the real host name never leaks into the
        # box (seen in the lab in `uname`/`hostname` and a C2 implant check-in).
        "--hostname",
        BOX_HOSTNAME,
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/dev/shm",
        "--tmpfs",
        "/tmp",
    ]

    # Network: --unshare-all already severed it; re-share only when the profile
    # opts in. 'off' leaves the box with no network namespace at all.
    if profile.network.mode == "on":
        command += ["--share-net"]
    command += ["--cap-drop", "ALL"]

    # Read-only system view, then the private home over a /home tmpfs so no
    # other user home is ever visible.
    for path in _RUNTIME_READONLY:
        command += ["--ro-bind-try", path, path]
    command += ["--tmpfs", "/home", "--bind", str(home_host), home_view]

    # Profile-declared paths (resolved + validated by the loader).
    for ro in profile.filesystem.read_only:
        command += ["--ro-bind-try", str(ro), str(ro)]
    for rw in profile.filesystem.read_write:
        # Skip the canonical box home (already bound above) to avoid a double
        # mount; create any other declared rw path so the bind does not fail.
        if str(rw) == str(home_host):
            continue
        Path(rw).mkdir(parents=True, exist_ok=True)
        command += ["--bind", str(rw), str(rw)]

    environment = _base_environment(home_view)
    command += ["--tmpfs", RUNTIME_DIR]

    _grant_display(command, environment, profile)
    if profile.devices.gpu:
        command += ["--dev-bind-try", "/dev/dri", "/dev/dri"]
    if profile.devices.audio:
        _grant_audio(command)
    if profile.devices.input:
        command += ["--dev-bind-try", "/dev/input", "/dev/input"]

    if profile.dbus_names and dbus_socket:
        command += ["--ro-bind", dbus_socket, f"{RUNTIME_DIR}/bus"]
        environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={RUNTIME_DIR}/bus"

    if seccomp_path:
        command += ["--seccomp", "@SECCOMP_FD@"]

    for key, value in environment.items():
        command += ["--setenv", key, value]

    return command + [profile.binary] + (argv or [])


def _base_environment(home_view: str) -> dict[str, str]:
    """Build a clean environment for the boxed app.

    Args:
        home_view (str): The in-box HOME path.

    Returns:
        dict[str, str]: Environment variables to set inside the box.
    """
    environment = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": home_view,
        "TERM": "xterm-256color",
        "XDG_RUNTIME_DIR": RUNTIME_DIR,
    }
    # Carry locale through so the app renders text correctly; nothing here
    # reveals the host user.
    for key in ("LANG", "LC_ALL", "LC_CTYPE"):
        if key in os.environ:
            environment[key] = os.environ[key]
    return environment


def _grant_display(
    command: list[str], environment: dict[str, str], profile: Profile
) -> None:
    """Add Wayland and/or X11 display access per the profile, in place.

    Wayland is preferred; X11 is bound only when the profile explicitly allows
    it (X11 lets an app read other windows and keystrokes — the GUI warns).

    Args:
        command (list[str]): The command being built, modified in place.
        environment (dict[str, str]): Environment to update with display vars.
        profile (Profile): The app box (its display policy).
    """
    if profile.display.prefer_wayland:
        wayland = os.environ.get("WAYLAND_DISPLAY")
        host_runtime = os.environ.get("XDG_RUNTIME_DIR", RUNTIME_DIR)
        if wayland and Path(host_runtime, wayland).exists():
            command += [
                "--ro-bind",
                f"{host_runtime}/{wayland}",
                f"{RUNTIME_DIR}/{wayland}",
            ]
            environment["WAYLAND_DISPLAY"] = wayland

    if profile.display.allow_x11:
        display = os.environ.get("DISPLAY")
        if display and display.startswith(":"):
            number = display.lstrip(":").split(".")[0]
            socket = f"/tmp/.X11-unix/X{number}"
            command += ["--ro-bind-try", socket, socket]
            environment["DISPLAY"] = display


def _grant_audio(command: list[str]) -> None:
    """Bind the current user's PipeWire/PulseAudio sockets, in place.

    Args:
        command (list[str]): The bwrap command being extended.
    """
    for name in ("pipewire-0", "pipewire-0-manager"):
        socket = f"{RUNTIME_DIR}/{name}"
        if Path(socket).exists():
            command += ["--ro-bind", socket, socket]
    pulse = f"{RUNTIME_DIR}/pulse"
    if Path(pulse).exists():
        command += ["--ro-bind", pulse, pulse]
