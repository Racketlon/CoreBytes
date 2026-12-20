"""Launch an app box: profile -> confined, resource-capped process.

This is the orchestrator behind ``corebytes run --profile <name>``. It ties the
Phase 2 helper to the Phase 3 backend:

1. build the bubblewrap argv from the resolved profile (fails closed on a layer
   that is not built yet, before anything else happens);
2. ask the privileged helper to create the box's cgroup;
3. spawn the box's top process **gated** - it execs ``/bin/sh``, which blocks on
   a one-shot pipe before it execs bubblewrap - then ask the helper to migrate
   that process into the cgroup, and only then release the gate, so bubblewrap
   and every child it forks are capped from the first instruction;
4. record the launch.

Why the helper does the migration (not the child itself): cgroup v2 forbids an
unprivileged process from moving a task across the hierarchy - from the user's
``user.slice`` into the box's cgroup under ``corebytes.slice`` - without write
access to their common ancestor (the root cgroup), which the box user does not
have. Delegating the box cgroup to the user is not enough. So the root helper
performs the move, but only after confirming the pid belongs to the caller
(``attach_process``). The gate makes the placement happen *before* the app runs,
with no window in which it executes outside its cap.

Every failure path is fail-closed: if the helper is unreachable, refuses, or the
process cannot be placed in its cgroup, the app is **not** run unconfined
(invariants 8, 9). A cgroup created in step 2 is torn down if a later step fails.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from corebytes.appbox.backend_linux import build_bwrap_command, helper_limits
from corebytes.appbox.preflight import userns_restriction_hint
from corebytes.appbox.profile import Profile, ProfileError, load_profile
from corebytes.appbox.registry import BoxRegistry
from corebytes.config.constants import OFFICIAL_PROFILES_DIR, USER_PROFILES_DIR
from corebytes.sandbox.helper_client import HelperClient, HelperError
from corebytes.sandbox.linux.spawn_env import BWRAP_SPAWN_CWD, bwrap_spawn_env

# A spawn function takes the bubblewrap argv and returns the started (but gated)
# box process together with a callable that releases the gate so it execs the
# app. Injected in tests so launch() runs without bwrap or a real helper.
SpawnFn = Callable[[list[str]], "tuple[subprocess.Popen[bytes], Callable[[], None]]"]


class LaunchError(Exception):
    """An app box could not be launched. Always fatal; the app does not run."""


def resolve_profile_path(name: str, platform: str | None = None) -> Path:
    """Find a profile file by name, user profiles taking precedence.

    Args:
        name (str): The profile (box) name.
        platform (str | None): The OS subfolder to search (``"linux"`` or
            ``"windows"``). ``None`` picks the running OS, so Windows resolves
            ``profiles/windows/`` and everything else ``profiles/linux/``.

    Returns:
        Path: The first matching ``<name>.toml``.

    Raises:
        LaunchError: No profile of that name exists in the search path.
    """
    if platform is None:
        platform = "windows" if os.name == "nt" else "linux"
    for base in (USER_PROFILES_DIR, OFFICIAL_PROFILES_DIR):
        candidate = base / platform / f"{name}.toml"
        if candidate.is_file():
            return candidate
    raise LaunchError(f"no profile named '{name}' found")


def launch(
    profile: Profile,
    extra_argv: list[str] | None = None,
    *,
    client: HelperClient | None = None,
    registry: BoxRegistry | None = None,
    spawn: SpawnFn | None = None,
) -> "subprocess.Popen[bytes]":
    """Launch a resolved profile as a confined, resource-capped process.

    Args:
        profile (Profile): The validated app-box profile.
        extra_argv (list[str] | None): Extra arguments for the app's binary.
        client (HelperClient | None): Helper client; a default one is built.
        registry (BoxRegistry | None): Status registry; a default one is built.
        spawn (SpawnFn | None): Process spawner; defaults to a gated bubblewrap
            spawn. Returns ``(process, release)``. Injected in tests.

    Returns:
        subprocess.Popen[bytes]: The started box process (released and running).

    Raises:
        LaunchError: The backend refused the profile, the helper was unreachable
            or refused, or the process could not be started/placed in its
            cgroup. The app is never run unconfined.
    """
    registry = registry or BoxRegistry()

    # Windows is a different confinement stack (a persistent Sandboxie box, not
    # bubblewrap + a cgroup placed by the helper), so it dispatches here before
    # any Linux-only helper/bwrap setup. Same contract: fail closed, never run
    # the app outside its box.
    if os.name == "nt":
        return _launch_windows(profile, list(extra_argv or []), registry=registry)

    client = client or HelperClient()
    spawn = spawn or _gated_bwrap_spawn

    # 1. Build the argv first: this fails closed on a profile that needs a layer
    #    we have not built (e.g. network allowlist) before we create any state.
    try:
        argv = build_bwrap_command(profile, list(extra_argv or []))
    except Exception as exc:  # AppBoxError and anything the backend raises
        raise LaunchError(f"cannot build box '{profile.name}': {exc}") from exc

    # 2. Create the cgroup. A helper failure is fatal - we do not fall back to
    #    running the app without its resource cap.
    try:
        client.start_sandbox(profile.name, **helper_limits(profile))
    except HelperError as exc:
        raise LaunchError(
            f"helper could not set up box '{profile.name}': {exc}"
        ) from exc

    # 3. Spawn gated, have the helper place the process in the cgroup, then
    #    release it. Any failure tears the cgroup down - the app never runs
    #    outside its cap (and if the gate is never released, never at all).
    try:
        process, release = spawn(argv)
    except Exception as exc:
        _safe_stop(client, profile.name)
        raise LaunchError(f"could not start box '{profile.name}': {exc}") from exc
    try:
        client.attach_process(profile.name, process.pid)
    except HelperError as exc:
        # The gated process is still blocked before exec; kill it, open the gate
        # so nothing is left waiting, and tear the cgroup down.
        process.kill()
        release()
        _safe_stop(client, profile.name)
        raise LaunchError(
            f"helper could not place box '{profile.name}' in its cgroup: {exc}"
        ) from exc
    # In the cgroup now: release the gate so sh execs bubblewrap (same pid).
    release()

    # 4. Record the launch (never the isolation state - see the registry).
    registry.record_launch(profile.name)
    return process


def _launch_windows(
    profile: Profile,
    extra_argv: list[str],
    *,
    registry: BoxRegistry,
) -> "subprocess.Popen[bytes]":
    """Launch a profile as a persistent Sandboxie app box on Windows.

    The Windows twin of the bubblewrap/cgroup path in :func:`launch`. It reuses
    the detonation stack's Sandboxie primitives
    (:mod:`corebytes.sandbox.windows.box`): make sure a persistent box section
    exists, then spawn the app in it with Start.exe and a **scrubbed** spawn
    environment, so CoreBytes' own secrets (the VirusTotal / Hybrid Analysis API
    keys) never reach the box process tree (invariant 10). Sandboxie rebuilds the
    boxed app's own environment from the registry, which for a trusted app the
    user runs is exactly what they want.

    Isolation is enforced by Sandboxie. The profile's resource limits
    (memory/pids/cpu) are a separate layer that needs the Windows helper's Job
    Object, which is not built yet; the box still launches and the registry
    records a *launch* (never an isolation-tested state - see the registry).

    Args:
        profile (Profile): The validated app-box profile.
        extra_argv (list[str]): Extra arguments passed to the app.
        registry (BoxRegistry): The status registry.

    Returns:
        subprocess.Popen[bytes]: The started Start.exe process.

    Raises:
        LaunchError: Sandboxie is missing, the profile needs a layer we cannot
            enforce on Windows yet (a network allowlist), or the spawn failed.
            The app is never launched outside its box (fail closed).
    """
    # Lazy, Windows-only imports: a Linux run never pays for them, and they are
    # not all importable on every platform.
    from corebytes.appbox.backend_windows import app_box_name
    from corebytes.sandbox.windows import box as winbox
    from corebytes.sandbox.windows.hidden import hidden_kwargs
    from corebytes.sandbox.windows.spawn_env import sandbox_spawn_env

    # Fail closed on a confinement layer we cannot honour on Windows yet: an
    # allowlist needs a filtering layer that does not exist, and granting full
    # network instead would exceed the profile's intent (matches the Linux
    # backend and backend_windows).
    if profile.network.mode == "allowlist":
        raise LaunchError(
            f"box '{profile.name}': network mode 'allowlist' is not enforceable on "
            "Windows yet; refusing to launch rather than grant full network"
        )

    # Fail closed with a clear cause when the app itself is missing. Sandboxie's
    # Start.exe answers a non-existent target with a cryptic "Could not invoke
    # program", so an absolute binary is checked on disk here first - Sandboxie
    # reads the real filesystem, so this is exactly the path it would resolve. A
    # bare name (no drive/separator) is left for Start.exe to resolve on PATH.
    binary_path = Path(profile.binary)
    if binary_path.is_absolute() and not binary_path.is_file():
        raise LaunchError(
            f"box '{profile.name}': program not found at {profile.binary}. "
            "Install the app there, or set the profile's 'binary' to its real path."
        )

    try:
        start_exe = winbox.find_start_exe()
    except winbox.SandboxieMissing as exc:
        raise LaunchError(f"cannot launch box '{profile.name}': {exc}") from exc

    name = app_box_name(profile)
    # A persistent app box: no AutoDelete (its state survives across launches);
    # intent 'app' keeps the normal box view (none of the detonation
    # profile-folder closes or honeypots). The outbound wall is raised only when
    # the profile asks for no network (WFP kernel enforcement is ensured by
    # ensure_box). drop_admin stays False (the DROP_ADMIN_RIGHTS default):
    # DropAdminRights=y bricks the boxed-process spawn on the running Windows
    # build (box.ensure_box even strips it on repair), so forcing it here would
    # stop the app launching - the Windows helper will own least-privilege later.
    try:
        winbox.ensure_box(
            name,
            offline=profile.network.mode == "off",
            auto_delete=False,
            start_exe=start_exe,
            intent="app",
            drop_admin=False,
        )
    except winbox.SandboxieMissing as exc:
        raise LaunchError(f"cannot prepare box '{profile.name}': {exc}") from exc

    command = [
        str(start_exe),
        f"/box:{name}",
        "/silent",
        profile.binary,
        *extra_argv,
    ]
    try:
        process = subprocess.Popen(command, env=sandbox_spawn_env(), **hidden_kwargs())
    except OSError as exc:
        raise LaunchError(f"could not start box '{profile.name}': {exc}") from exc

    registry.record_launch(profile.name)
    return process


def run_cli(argv: list[str]) -> int:
    """Handle ``corebytes run --profile <name> [-- <args>]``.

    Args:
        argv (list[str]): Arguments after the ``run`` keyword.

    Returns:
        int: The box process's exit status, or 1 on a launch failure.
    """
    import argparse
    import sys

    parser = argparse.ArgumentParser(prog="corebytes run", add_help=True)
    parser.add_argument("--profile", required=True, help="app-box profile name")
    parser.add_argument(
        "args", nargs="*", help="arguments passed to the app (after --)"
    )
    parsed = parser.parse_args(argv)

    # Advisory only, Linux: if the host restricts unprivileged user namespaces,
    # the bwrap box fails closed with a cryptic error - surface the real cause up
    # front; never block the launch. Windows uses Sandboxie, which has no such
    # dependency, so the probe (which reads /proc) is skipped there.
    if os.name != "nt":
        hint = userns_restriction_hint()
        if hint is not None:
            print(f"corebytes run: warning: {hint}", file=sys.stderr)

    try:
        profile = load_profile(resolve_profile_path(parsed.profile))
    except (LaunchError, ProfileError) as exc:
        print(f"corebytes run: {exc}", file=sys.stderr)
        return 1

    # Wayland confines a window to itself; X11 lets any client in the box read
    # every other window's pixels and keystrokes, so an X11 grant weakens the
    # box. Warn (never block - some apps are X11-only); the profile opted in.
    # X11/Wayland are Linux display stacks, so this advisory is Linux-only.
    if os.name != "nt" and profile.display.allow_x11:
        print(
            f"corebytes run: warning: profile '{profile.name}' allows X11; an app "
            "on X11 can read other windows and keystrokes. Prefer a Wayland "
            "build where possible.",
            file=sys.stderr,
        )

    # Windows is honest about the gap: Sandboxie enforces the box ISOLATION, but
    # the profile's resource limits need the (not-yet-built) Windows helper's Job
    # Object, so they are not applied yet. Say so (never block - isolation is the
    # security boundary; a cap is not), so the cap is never silently assumed.
    if os.name == "nt":
        print(
            f"corebytes run: note: box '{profile.name}' is isolated by Sandboxie; "
            "its resource limits (memory/pids/cpu) are not enforced on Windows "
            "yet.",
            file=sys.stderr,
        )

    try:
        process = launch(profile, parsed.args)
    except (LaunchError, ProfileError) as exc:
        print(f"corebytes run: {exc}", file=sys.stderr)
        return 1

    # Foreground: wait for the app, then (Linux) tear down its cgroup, best
    # effort. A Windows app box is persistent and has no cgroup to stop, so the
    # Linux helper is not contacted there.
    try:
        return process.wait()
    finally:
        if os.name != "nt":
            _safe_stop(HelperClient(), profile.name)


# The gate shell: exec /bin/sh, block reading a one-byte FIFO, then replace the
# shell with bubblewrap (same pid, so the cgroup the helper placed it in carries
# over). $0 is a label, $1 the FIFO path, $2.. the bubblewrap argv. ``read``'s
# open of the FIFO blocks until the launcher opens the write end, which it does
# only after the helper has moved this pid into the box cgroup.
_GATE_SCRIPT = 'read _ < "$1"; shift; exec "$@"'


def _gated_bwrap_spawn(
    argv: list[str],
) -> "tuple[subprocess.Popen[bytes], Callable[[], None]]":
    """Start the box's top process gated before it execs bubblewrap.

    Args:
        argv (list[str]): The bubblewrap command line.

    Returns:
        tuple[subprocess.Popen[bytes], Callable[[], None]]: The started (gated)
        process, and a ``release`` callable that opens the gate so the process
        execs bubblewrap. ``release`` also removes the FIFO and never raises.

    Notes:
        ``Popen`` returns as soon as ``/bin/sh`` execs; the shell then blocks on
        the FIFO *inside* the running process, so the launcher has the pid before
        bubblewrap (and the app) ever starts. Opening the gate for read-write
        with ``O_NONBLOCK`` never blocks even if the process was killed, so
        ``release`` is always safe to call during cleanup (fail closed).
    """
    gate_dir = tempfile.mkdtemp(prefix="corebytes-box-")
    gate = os.path.join(gate_dir, "gate")
    os.mkfifo(gate, 0o600)

    wrapper = ["/bin/sh", "-c", _GATE_SCRIPT, "corebytes-box", gate, *argv]
    try:
        # Spawn with a scrubbed environment, never CoreBytes' own. The gate
        # shell execs bwrap in this same pid, so bwrap becomes PID 1 inside the
        # box; --clearenv scrubs the *app's* env but not bwrap's own, and
        # /proc/1/environ is readable by the box uid. Inheriting os.environ
        # here would leak every secret we hold - the VirusTotal / Hybrid
        # Analysis API keys included - to anything that gets code execution in
        # the box (invariant 10). Only a PATH to find bwrap survives.
        process = subprocess.Popen(wrapper, env=bwrap_spawn_env(), cwd=BWRAP_SPAWN_CWD)
    except Exception:
        # Spawn failed: clean up the FIFO before propagating so we leak nothing.
        _remove_gate(gate, gate_dir)
        raise

    def release() -> None:
        try:
            fd = os.open(gate, os.O_RDWR | os.O_NONBLOCK)
            try:
                os.write(fd, b"x")
            finally:
                os.close(fd)
        except OSError:
            pass
        finally:
            _remove_gate(gate, gate_dir)

    return process, release


def _remove_gate(gate: str, gate_dir: str) -> None:
    """Remove the gate FIFO and its directory, ignoring absence.

    Args:
        gate (str): The FIFO path.
        gate_dir (str): The temporary directory holding it.

    Returns:
        None.
    """
    for path, remove in ((gate, os.unlink), (gate_dir, os.rmdir)):
        try:
            remove(path)
        except OSError:
            pass


def _safe_stop(client: HelperClient, name: str) -> None:
    """Best-effort cgroup teardown; never raises (cleanup must not mask errors).

    Args:
        client (HelperClient): The helper client.
        name (str): The box name.

    Returns:
        None.
    """
    try:
        client.stop_sandbox(name)
    except HelperError:
        pass
