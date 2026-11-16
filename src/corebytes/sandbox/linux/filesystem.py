"""
Sandbox Filesystem Module

Builds the filesystem the sandboxed program sees. Instead of mounting
the whole host root (which would expose every secret in the home
directory, even read-only), we mount only a small read-only runtime view
and then add exactly what the policy asks for.

Default view:

    /usr /lib /lib64 /bin /sbin    read-only   runtime and libraries
    selected /etc entries          read-only   ld.so, nss, tls, fonts
    /proc /dev /tmp                fresh and private
    /home/corebytes                per-app home, persistent or tmpfs
    policy.fs_read                 read-only, added explicitly
    policy.fs_write                read-write, added explicitly

The host home directory is never mounted unless the policy names a
sub-folder inside it. The path lists themselves live in configs.py so a
user can tune them without touching the engine.
"""

import os
from pathlib import Path

from corebytes.config import configs
from corebytes.config.configs import (
    LINUX_SANDBOX_HOME_FOLDER,
    SANDBOX_ETC_ALLOW,
    SANDBOX_RUNTIME_ROOTS,
)
from corebytes.config.constants import APPS_DIR
from corebytes.sandbox.policy import PolicyError
from corebytes.sandbox.linux.policy import Policy


def runtime_readonly_paths() -> list[str]:
    """
    Return the host paths that form the minimal read-only runtime view.

    The engine mounts each path read-only inside the sandbox. The list is
    the system trees from SANDBOX_RUNTIME_ROOTS plus the individual /etc
    entries from SANDBOX_ETC_ALLOW, expanded to absolute paths.

    Returns:
        list[str]: The host paths to mount read-only.
    """
    paths = list(SANDBOX_RUNTIME_ROOTS)
    paths += [f"/etc/{name}" for name in SANDBOX_ETC_ALLOW]
    return paths


def sandbox_home(name: str) -> Path:
    """
    Return the private per-policy home folder under APPS_DIR.

    Args:
        name (str): The policy name, used as the folder name.

    Returns:
        Path: The per-app home directory under APPS_DIR.

    Raises:
        PolicyError: If the name would escape APPS_DIR. The policy loader
            already rejects separators, but callers can construct a Policy
            directly, so the containment check lives at the path builder
            too: a name like "../../.ssh" must never become a bind source.
    """
    root = Path(APPS_DIR).resolve()
    candidate = (root / name).resolve()
    if candidate.parent != root:
        raise PolicyError(
            f"policy name {name!r} resolves outside the sandbox app folder"
        )
    return candidate


def resolve_home(policy: Policy) -> Path:
    """
    Resolve the host folder that backs a policy's sandbox home.

    A persistent home for a trusted program (app/browser intent) is the
    user's *real* home: GUI tools such as Zed or Firefox keep their state
    in ``~/.config/...``, so a blank per-policy folder would start every
    run without the user's settings and apps would hunt for config that
    does not exist. The host folder is bound at its own host path, so
    config paths inside the sandbox resolve exactly like on the host.

    An untrusted program never sees that: the detonate intent keeps its
    private per-policy home (and the default detonate sheet is tmpfs
    anyway), so behaviour analysis stays blank-life regardless of what
    the policy names alongside the real home would suggest.

    Args:
        policy (Policy): The policy whose home mode and intent apply.

    Returns:
        Path: The host folder to bind as the sandbox home.
    """
    if policy.home_mode == "persistent" and policy.intent in ("app", "browser"):
        return Path.home()
    return sandbox_home(policy.name)


def sandbox_home_view(policy: Policy) -> Path:
    """
    Return the path the resolved home appears at inside the sandbox.

    The real user home keeps its own host path (the apps' stored config
    paths then match the host), every private or ephemeral home shows up
    as the standard ``/home/corebytes``.

    Args:
        policy (Policy): The policy whose home mode and intent apply.

    Returns:
        Path: The in-sandbox mount point of the resolved home.
    """
    if policy.home_mode == "persistent" and policy.intent in ("app", "browser"):
        return resolve_home(policy)
    return Path(LINUX_SANDBOX_HOME_FOLDER)


def honeypot_folder() -> Path:
    """
    Return the host folder that holds the planted decoy files.

    The folder is created on first use and reused across detonations:
    every run mounts the same well-known decoy paths into its ephemeral
    home, so the strace lines a sample leaves behind are comparable
    between runs and the honeypot detector's table
    (configs.SANDBOX_HONEYPOT_FILES) matches exactly what the sample sees.

    Returns:
        Path: The decoy seed folder on the host.
    """
    folder = APPS_DIR / "honeypot"
    folder.mkdir(parents=True, exist_ok=True)
    for relative in configs.SANDBOX_HONEYPOT_FILES:
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        path.write_text(configs.SANDBOX_HONEYPOT_CONTENT)
    return folder


def honeypot_paths() -> list[Path]:
    """
    Return the host paths of the decoy files a traced run should see.

    Args:
        None.

    Returns:
        list[Path]: Expected decoy files under the shared honeypot folder.
    """
    folder = APPS_DIR / "honeypot"
    return [folder / Path(relative) for relative in configs.SANDBOX_HONEYPOT_FILES]


def honeypot_arguments() -> list[str]:
    """
    Build the bubblewrap arguments that mount the decoy files.

    Every honeypot is mounted read-only into its policy-relative place
    under /home/corebytes, so the decoy Documents and Photos folders
    exist for a detonate run without exposing any host content. The
    read-only mount means a sample that deletes or re-encrypts a decoy
    only produces EROFS in the trace - the observation, not the damage,
    is the point.

    Returns:
        list[str]: The bubblewrap arguments for all planted decoys.
    """
    folder = str(honeypot_folder())
    arguments: list[str] = []
    for relative in configs.SANDBOX_HONEYPOT_FILES:
        arguments += [
            "--ro-bind-try",
            f"{folder}/{relative}",
            f"/home/corebytes/{relative}",
        ]
    return arguments


def hides_host_identity(policy: Policy) -> bool:
    """
    Report whether the sandbox must hide the host's user/group database.

    Every run whose home shows up as the standard /home/corebytes is
    identity-cloaked: an untrusted program (detonate) must never read
    the analyst's username or the other host accounts from /etc/passwd.
    A trusted persistent app/browser keeps the real user home at its own
    path, so the real database matches what such programs expect.

    Args:
        policy (Policy): The policy whose home mode and intent apply.

    Returns:
        bool: True when the fake /etc/passwd and /etc/group must be
        mounted over the runtime view's real ones.
    """
    return str(sandbox_home_view(policy)) == LINUX_SANDBOX_HOME_FOLDER


def fake_identity_folder(home: str = LINUX_SANDBOX_HOME_FOLDER) -> Path:
    """
    Build the minimal /etc skeleton that names the sandbox user.

    Inside a bwrap jail with --unshare-user the numeric uid stays the
    host's (1000 typically), but name resolution reads /etc/passwd - so
    without an override the sample sees the analyst's real username and
    every other account on the machine (ftp, ubuntu, service users...).
    This writes a three-line shadow database under APPS_DIR/fake-etc
    that maps the sandbox uid/gid to the corebytes user living in
    ``home``, plus root and nobody for programs that expect them to
    exist. The folder is refreshed on every run so it always matches
    the current user and home layout.

    Args:
        home (str): The home path that the corebytes passwd entry
            points at; the standard /home/corebytes for ephemeral and
            private homes.

    Returns:
        Path: The host folder containing the fake passwd and group.
    """
    folder = APPS_DIR / "fake-etc"
    folder.mkdir(parents=True, exist_ok=True)
    uid = os.getuid()
    gid = os.getgid()
    passwd = (
        "root:x:0:0:root:/root:/bin/sh\n"
        f"corebytes:x:{uid}:{gid}:corebytes:{home}:/bin/sh\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    )
    group = "root:x:0:\n" f"corebytes:x:{gid}:\n" "nogroup:x:65534:\n"
    (folder / "passwd").write_text(passwd)
    (folder / "group").write_text(group)
    return folder


def bind_arguments(source: str, writable: bool = False) -> list[str]:
    """
    Build the bubblewrap arguments that mount one host path.

    A read-only mount uses --ro-bind-try and a writable mount uses
    --bind-try; the "-try" variant keeps the sandbox working when a path
    does not exist on this host.

    Args:
        source (str): The host path to mount.
        writable (bool): True for a read-write mount.

    Returns:
        list[str]: The bubblewrap arguments for this single path.
    """
    flag = "--bind-try" if writable else "--ro-bind-try"
    return [flag, source, source]
