"""Launch an app box: profile -> confined, resource-capped process.

This is the orchestrator behind ``corebytes run --profile <name>``. It ties the
Phase 2 helper to the Phase 3 backend:

1. build the bubblewrap argv from the resolved profile (fails closed on a layer
   that is not built yet, before anything else happens);
2. ask the privileged helper to create the box's cgroup and **delegate** its
   membership to this user (so step 4 can place the process in it);
3. spawn bubblewrap, and inside the child - before the app ever execs - join the
   delegated cgroup, so the app and all its children are capped from the first
   instruction;
4. record the launch.

Every failure path is fail-closed: if the helper is unreachable, refuses, or the
process cannot be placed in its cgroup, the app is **not** run unconfined
(invariants 8, 9). A cgroup created in step 2 is torn down if a later step fails.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Callable

from corebytes.appbox.backend_linux import build_bwrap_command, helper_limits
from corebytes.appbox.profile import Profile, ProfileError, load_profile
from corebytes.appbox.registry import BoxRegistry
from corebytes.config.constants import (
    HELPER_CGROUP_ROOT,
    OFFICIAL_PROFILES_DIR,
    USER_PROFILES_DIR,
)
from corebytes.sandbox.helper_client import HelperClient, HelperError

# A spawn function takes the argv and the box's cgroup.procs path and returns a
# started process. Injected in tests so launch() runs without bwrap or a helper.
SpawnFn = Callable[[list[str], Path], "subprocess.Popen[bytes]"]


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
    cgroup_root: str = HELPER_CGROUP_ROOT,
) -> "subprocess.Popen[bytes]":
    """Launch a resolved profile as a confined, resource-capped process.

    Args:
        profile (Profile): The validated app-box profile.
        extra_argv (list[str] | None): Extra arguments for the app's binary.
        client (HelperClient | None): Helper client; a default one is built.
        registry (BoxRegistry | None): Status registry; a default one is built.
        spawn (SpawnFn | None): Process spawner; defaults to a bubblewrap spawn
            that joins the delegated cgroup before exec. Injected in tests.
        cgroup_root (str): The delegated cgroup base. Defaults to the system one.

    Returns:
        subprocess.Popen[bytes]: The started box process.

    Raises:
        LaunchError: The backend refused the profile, the helper was unreachable
            or refused, or the process could not be started/placed in its
            cgroup. The app is never run unconfined.
    """
    client = client or HelperClient()
    registry = registry or BoxRegistry()
    spawn = spawn or _bwrap_spawn

    # 1. Build the argv first: this fails closed on a profile that needs a layer
    #    we have not built (e.g. network allowlist) before we create any state.
    try:
        argv = build_bwrap_command(profile, list(extra_argv or []))
    except Exception as exc:  # AppBoxError and anything the backend raises
        raise LaunchError(f"cannot build box '{profile.name}': {exc}") from exc

    # 2. Create and delegate the cgroup. A helper failure is fatal - we do not
    #    fall back to running the app without its resource cap.
    try:
        client.start_sandbox(profile.name, **helper_limits(profile))
    except HelperError as exc:
        raise LaunchError(
            f"helper could not set up box '{profile.name}': {exc}"
        ) from exc

    # 3. Spawn into the delegated cgroup; tear the cgroup down if it fails.
    cgroup_procs = Path(cgroup_root) / profile.name / "cgroup.procs"
    try:
        process = spawn(argv, cgroup_procs)
    except Exception as exc:
        _safe_stop(client, profile.name)
        raise LaunchError(f"could not start box '{profile.name}': {exc}") from exc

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

    try:
        profile = load_profile(resolve_profile_path(parsed.profile))
        process = launch(profile, parsed.args)
    except (LaunchError, ProfileError) as exc:
        print(f"corebytes run: {exc}", file=sys.stderr)
        return 1

    # Foreground: wait for the app, then tear down its cgroup (best effort).
    try:
        return process.wait()
    finally:
        _safe_stop(HelperClient(), profile.name)


def _bwrap_spawn(argv: list[str], cgroup_procs: Path) -> "subprocess.Popen[bytes]":
    """Start bubblewrap, joining the delegated cgroup before the app execs.

    Args:
        argv (list[str]): The bubblewrap command line.
        cgroup_procs (Path): The box cgroup's ``cgroup.procs`` (writable by us
            because the helper delegated it).

    Returns:
        subprocess.Popen[bytes]: The started process.

    Notes:
        The child writes its own pid to ``cgroup.procs`` in ``preexec_fn`` -
        after fork, before exec - so the app is inside the cgroup from its first
        instruction. If that write fails the child dies and ``Popen`` raises, so
        the app never runs outside its cap (fail closed).
    """

    def _join_cgroup() -> None:
        with open(cgroup_procs, "w", encoding="ascii") as handle:
            handle.write(str(os.getpid()))

    return subprocess.Popen(argv, preexec_fn=_join_cgroup)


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
