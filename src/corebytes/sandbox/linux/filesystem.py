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

from pathlib import Path

from corebytes.config import configs
from corebytes.config.configs import SANDBOX_ETC_ALLOW, SANDBOX_RUNTIME_ROOTS
from corebytes.config.constants import APPS_DIR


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
    Return the host folder used as the private home for one policy.

    Args:
        name (str): The policy name, used as the folder name.

    Returns:
        Path: The per-app home directory under APPS_DIR.
    """
    return APPS_DIR / name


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
