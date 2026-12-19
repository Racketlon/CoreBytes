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


def resolve_profile_path(name: str, platform: str = "linux") -> Path:
    """Find a profile file by name, user profiles taking precedence.

    Args:
        name (str): The profile (box) name.
        platform (str): The OS subfolder to search (``"linux"``).

    Returns:
        Path: The first matching ``<name>.toml``.

    Raises:
        LaunchError: No profile of that name exists in the search path.
    """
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
    client = client or HelperClient()
    registry = registry or BoxRegistry()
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

    # Advisory only: if the host restricts unprivileged user namespaces, the box
    # will fail closed with a cryptic bwrap error. Surface the real cause up
    # front; never block the launch (a setup we cannot detect may still work).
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
    if profile.display.allow_x11:
        print(
            f"corebytes run: warning: profile '{profile.name}' allows X11; an app "
            "on X11 can read other windows and keystrokes. Prefer a Wayland "
            "build where possible.",
            file=sys.stderr,
        )

    try:
        process = launch(profile, parsed.args)
    except (LaunchError, ProfileError) as exc:
        print(f"corebytes run: {exc}", file=sys.stderr)
        return 1

    # Foreground: wait for the app, then tear down its cgroup (best effort).
    try:
        return process.wait()
    finally:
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
