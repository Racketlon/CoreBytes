"""
Sandbox Backends Module

Translates a policy into the bubblewrap command line. bubblewrap is the
one backend: rootless, it uses unprivileged user namespaces and no setuid
binary. It does namespaces, the filesystem view and loads the seccomp
filter.

Resource caps are never applied here; they belong to limits.py.
"""

import os
from pathlib import Path

from corebytes.config.configs import LINUX_SANDBOX_HOME_FOLDER
from corebytes.config.constants import RUNTIME_DIR
from corebytes.sandbox.linux import filesystem
from corebytes.sandbox.linux.policy import Policy


def build_bwrap_command(
    policy: Policy,
    binary: str,
    argv: list[str],
    *,
    seccomp_path: str | None = None,
    dbus_socket: str | None = None,
) -> list[str]:
    """
    Build the full bubblewrap command line for a policy.

    The command starts from a fresh set of namespaces, a minimal
    read-only runtime view and a private home, then adds the grants the
    policy asks for.

    Args:
        policy (Policy): The policy to translate.
        binary (str): The program to run inside the sandbox.
        argv (list[str]): Arguments passed to that program.
        seccomp_path (str | None): Path to a compiled BPF filter.
        dbus_socket (str | None): Path to a filtered D-Bus socket.

    Returns:
        list[str]: The complete bwrap command line.

    Notes:
        With policy.trace, the sample runs under the strace wrapper
        (``sh -c 'strace ... "$@"'``) instead of directly: the write end
        of the trace pipe arrives as the wrapper's **stdin**, so strace
        streams its syscall lines to ``/proc/self/fd/0`` and the user
        only ever sees what the sample itself printed. The read end
        stays with the engine and feeds the monitored evidence stream.

    """
    command = [
        "bwrap",
        "--unshare-all",
        "--unshare-user",
        "--die-with-parent",
        "--new-session",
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

    if policy.network in ("host", "proxy"):
        command += ["--share-net"]
    if policy.no_new_userns:
        command += ["--disable-userns"]
    command += ["--cap-drop", "ALL"]

    command += _bwrap_runtime_view(policy)

    environment = _base_environment(str(filesystem.sandbox_home_view(policy)))
    command += ["--tmpfs", RUNTIME_DIR]
    if policy.gui:
        _grant_gui(command, environment)
    if policy.audio:
        _grant_audio(command)
    if policy.dbus and dbus_socket:
        command += ["--ro-bind", dbus_socket, f"{RUNTIME_DIR}/bus"]
        environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={RUNTIME_DIR}/bus"

    if seccomp_path:
        # The engine replaces @SECCOMP_FD@ with the open file descriptor
        # number of the BPF file before the process is spawned.
        command += ["--seccomp", "@SECCOMP_FD@"]

    for key, value in environment.items():
        command += ["--setenv", key, value]

    if policy.trace:
        # The "$@" form passes the sample binary and its argv through
        # word-boundary-safe without building a quoting maze. The trace
        # goes to the pipe that arrives as the wrapper's stdin (the
        # engine hands it a separate open pipe): strace re-opens
        # /proc/self/fd/0 and writes the syscall flood there, which
        # keeps that flood out of the user-visible sample stream.
        #
        # The sample itself is run under an inner shell that points its
        # stdin at /dev/null ('exec "$@" 0</dev/null'). Without this the
        # sample would inherit the wrapper's fd 0 - the trace pipe write
        # end - and could write forged "syscall" lines straight into the
        # trusted trace stream that the monitors parse (finding #4). strace
        # opened its own -o handle while fd 0 was still the pipe, so the
        # real trace keeps flowing; strace does not pass that handle to the
        # tracee (verified), so /dev/null is the sample's only stdin and it
        # has no path to the trace stream.
        trace_statement = (
            "strace -f -q -s 128 "
            "-e inject=kill,tgkill:error=EPERM "
            "-o /proc/self/fd/0 "
            '/bin/sh -c \'exec "$@" 0</dev/null\' corebytes-trace-shim "$@"'
        )
        # The bare "sh" is $0 for the -c script: sh eats the first word
        # after the script, so without it the sample binary would be
        # swallowed and "$@" would start at the sample's argv.
        return command + ["/bin/sh", "-c", trace_statement, "sh", binary] + argv
    return command + [binary] + argv


def _bwrap_runtime_view(policy: Policy) -> list[str]:
    """
    Build the read-only runtime and home portion of a bwrap command.

    Args:
        policy (Policy): The policy whose paths and home mode apply.

    Returns:
        list[str]: The bubblewrap arguments for the filesystem view.

    """
    parts: list[str] = []
    for path in filesystem.runtime_readonly_paths():
        parts += ["--ro-bind-try", path, path]

    home = filesystem.resolve_home(policy)
    # A real persistent home (trusted app/browser) owns the user's actual
    # home directory and keeps its host path; a private per-policy folder
    # is prepared and appears inside as /home/corebytes.
    if policy.home_mode == "persistent" and str(home) != str(Path.home()):
        home.mkdir(parents=True, exist_ok=True)
        os.chmod(home, 0o700)

    parts += ["--tmpfs", "/home"]
    if policy.home_mode == "tmpfs":
        parts += ["--dir", "/home/corebytes"]
        if policy.trace:
            # Planted decoys make the ephemeral home look like a live
            # user home (Documents, Photos) - read-only on purpose,
            # so a sample that hunts for them leaves the evidence in
            # the trace instead of destroying it. Only the detonate
            # side gets them: a persistent app or browser home owns
            # its real folders.
            parts += filesystem.honeypot_arguments()
    else:
        parts += ["--bind", str(home), str(filesystem.sandbox_home_view(policy))]

    for path in policy.fs_read:
        parts += filesystem.bind_arguments(path, writable=False)
    for path in policy.fs_write:
        Path(path).mkdir(parents=True, exist_ok=True)
        parts += filesystem.bind_arguments(path, writable=True)

    if filesystem.hides_host_identity(policy):
        # The real /etc/passwd and /etc/group from the runtime view
        # would tell the sample the analyst's username and every other
        # host account (ftp, ubuntu, service users...). A minimal fake
        # database names the sandbox uid corebytes instead. It is bound
        # last on purpose: the later bwrap mount shadows the earlier
        # real file at the same path.
        fake_etc = filesystem.fake_identity_folder(
            str(filesystem.sandbox_home_view(policy))
        )
        parts += ["--ro-bind", str(fake_etc / "passwd"), "/etc/passwd"]
        parts += ["--ro-bind", str(fake_etc / "group"), "/etc/group"]
    return parts


def _base_environment(home: str = LINUX_SANDBOX_HOME_FOLDER) -> dict[str, str]:
    """
    Build a clean environment for the sandboxed program.

    Args:
        home (str): The in-sandbox home path; the real user home keeps
            its host path, every ephemeral/private home is the standard
            /home/corebytes named by LINUX_SANDBOX_HOME_FOLDER.

    Returns:
        dict[str, str]: The environment variables to set.

    """
    environment = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "TERM": "xterm-256color",
        "XDG_RUNTIME_DIR": RUNTIME_DIR,
    }
    for key in ("LANG", "LC_ALL", "LC_CTYPE"):
        if key in os.environ:
            environment[key] = os.environ[key]
    return environment


def _grant_gui(command: list[str], environment: dict[str, str]) -> None:
    """
    Add X11/Wayland and GPU access to a bwrap command in place.

    The GPU device is not a file or network boundary, so exposing it does
    not weaken confinement, but it lets a browser render in hardware.

    Args:
        command (list[str]): The command being built, modified in place.
        environment (dict[str, str]): Environment to update with the
            display variables.

    """
    command += ["--dev-bind-try", "/dev/dri", "/dev/dri"]

    wayland = os.environ.get("WAYLAND_DISPLAY")
    host_runtime = os.environ.get("XDG_RUNTIME_DIR", RUNTIME_DIR)
    if wayland and Path(host_runtime, wayland).exists():
        command += [
            "--ro-bind",
            f"{host_runtime}/{wayland}",
            f"{RUNTIME_DIR}/{wayland}",
        ]
        environment["WAYLAND_DISPLAY"] = wayland

    display = os.environ.get("DISPLAY")
    if display and display.startswith(":"):
        number = display.lstrip(":").split(".")[0]
        socket = f"/tmp/.X11-unix/X{number}"
        command += ["--ro-bind-try", socket, socket]
        auth = os.environ.get("XAUTHORITY") or str(Path.home() / ".Xauthority")
        if Path(auth).exists():
            # Bind the cookie inside the in-sandbox home, NOT at its host
            # path. Binding /home/andreas/.Xauthority at itself makes bwrap
            # materialise /home/andreas inside the tmpfs /home, leaking the
            # analyst's real username into the jail and breaking the fake
            # identity (which only knows /home/corebytes). HOME is already
            # the in-sandbox home view at this point.
            sandbox_auth = f"{environment['HOME']}/.Xauthority"
            command += ["--ro-bind", auth, sandbox_auth]
            environment["XAUTHORITY"] = sandbox_auth
        environment["DISPLAY"] = display


def _grant_audio(command: list[str]) -> None:
    """
    Add the PipeWire/PulseAudio sockets of the current user.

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
