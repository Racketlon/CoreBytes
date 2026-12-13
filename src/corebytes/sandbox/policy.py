"""
Shared Sandbox Policy Core.

The platform-neutral half of the policy system. Every platform policy
(corebytes.sandbox.linux.policy, corebytes.sandbox.windows.policy) is
built on this core: it owns the vocabulary both platforms share (the
intents, the home modes, the TOML file format skeleton), the shared
validation and the shared save/load plumbing.

What stays platform specific - and why:

The Policy dataclass is NOT shared as one superset. A policy field is a
promise that a backend enforces something; fs mounts, seccomp and the
user-namespace lock exist only for the Linux backends, and the Sandboxie
box enforces nothing of them. A Windows policy carrying a silent
``seccomp = "allowlist"`` would look stronger than it is, which is worse
than the key's absence. So each platform keeps its own Policy with
exactly the fields its backend honours, and everything that is genuinely
the same on both platforms (intents, home modes, TOML skeleton, unknown-
key rejection, companion-file lookup, staged save) lives here once.
"""

import hashlib
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from corebytes.config.configs import SANDBOX_CONFIG_FOLDER

# The program classes are one shared vocabulary on purpose: the
# monitoring package scopes its signal rows by the same intent names,
# and cross-platform verdicts compare like with like.
INTENTS = ("detonate", "app", "browser")

# Same words on both platforms, same meaning: "tmpfs" throws the home /
# box contents away after the run, "persistent" keeps them so a trusted
# app keeps its config across runs.
HOME_MODES = ("tmpfs", "persistent")


class PolicyError(ValueError):
    """
    Raised when a policy is invalid or inconsistent.
    """


# The TOML keys every platform policy understands. They are the fields
# of PolicyBase below; a platform adds its own keys on top (see
# LINUX_POLICY_KEYS). Loading rejects anything outside the platform's
# set: an unknown key must never be silently ignored, because a typo in
# a hand-edited policy would otherwise weaken a permission without the
# user noticing.
SHARED_POLICY_KEYS = frozenset(
    {
        "name",
        "intent",
        "network",
        "home_mode",
        "trace",
        "timeout",
    }
)

# The keys the Linux backends understand on top of the shared skeleton:
# path grants, session plumbing, syscall filtering and the resource
# caps. Windows understands only SHARED_POLICY_KEYS - the box is the
# mechanism for everything these keys would name.
LINUX_POLICY_KEYS = SHARED_POLICY_KEYS | {
    "fs_read",
    "fs_write",
    "gui",
    "audio",
    "dbus",
    "dbus_talk",
    "seccomp",
    "no_new_userns",
    "memory_mb",
    "pids_max",
    "cpu_percent",
}


@dataclass
class PolicyBase:
    """
    The platform-neutral fields of one permission sheet.

    Every platform Policy derives from this base, so the shared
    validation (intent, home mode, timeout) runs for free and the TOML
    skeleton is written once. The network default is left to the
    platform subclass, because the safe default differs with the
    mechanism (both platforms now share the same words, "none"/"host").

    Attributes:
        name: Policy name (box name on Windows, home folder name on
            Linux).
        intent: Program class, one of INTENTS.
        network: The platform's network mode (see the platform's
            NETWORK_MODES).
        home_mode: "tmpfs" or "persistent" (see HOME_MODES).
        trace: Run the platform evidence stream (strace / Sysmon tail).
        timeout: Wall-clock cap in seconds, 0 means no cap.

    """

    name: str
    intent: str = "detonate"
    network: str = ""
    home_mode: str = "tmpfs"
    trace: bool = False
    timeout: int = 30

    def __post_init__(self) -> None:
        """
        Validate the shared fields and raise PolicyError on a bad value.

        We validate here so a broken policy fails before the engine
        starts a process, not somewhere in the middle of the run. The
        platform subclass validates its own fields first (its network
        vocabulary differs) and then chains into this check.

        """
        # A policy name also names the private home folder (Linux) and the
        # box section (Windows). Human-readable names are fine - spaces and
        # dots stay - but a separator or a relative-path component would let
        # a hand-edited companion TOML point the home at an arbitrary host
        # directory. The platform path builders check containment again;
        # this stops the dangerous string at the first common gate.
        if not isinstance(self.name, str) or not self.name:
            raise PolicyError("policy name must be a non-empty string")
        if (
            self.name in (".", "..")
            or any(character in self.name for character in ("/", "\\", "\x00"))
            or any(ord(character) < 32 for character in self.name)
        ):
            raise PolicyError(
                "policy name must not be a path: separators, '.' and '..' "
                f"are not allowed, got {self.name!r}"
            )
        if self.intent not in INTENTS:
            raise PolicyError(f"intent must be one of {INTENTS}, got {self.intent!r}")
        if self.home_mode not in HOME_MODES:
            raise PolicyError(
                f"home_mode must be one of {HOME_MODES}, got {self.home_mode!r}"
            )
        if self.timeout < 0:
            raise PolicyError("timeout must be >= 0 (0 = unlimited)")


def _toml_string(value: str) -> str:
    """
    Render one string as a quoted TOML string literal.

    Args:
        value (str): The raw string.

    Returns:
        str: The value inside double quotes with escapes applied.

    """
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def read_policy_toml(path: Path, known_keys: Iterable[str]) -> dict:
    """
    Parse a policy TOML file and reject anything the platform cannot use.

    Both platform loaders start here: the file must parse, must only
    name keys the platform's backend honours and must carry a name. The
    unknown-key rejection is deliberate strictness - a hand-edited key
    that is silently dropped would weaken a permission without any
    sign; failing loudly sends the user to the editor instead.

    Args:
        path (Path): Path to the TOML policy file.
        known_keys (Iterable[str]): The keys the platform understands
            (SHARED_POLICY_KEYS, or LINUX_POLICY_KEYS on Linux).

    Returns:
        dict: The parsed TOML body.

    Raises:
        PolicyError: If the file contains unknown keys or misses a name.
        OSError: If the file cannot be read.

    """
    with Path(path).open("rb") as handle:
        raw = tomllib.load(handle)

    unknown = set(raw) - set(known_keys)
    if unknown:
        raise PolicyError(f"unknown keys in {Path(path).name}: {sorted(unknown)}")
    if "name" not in raw:
        raise PolicyError(f"policy {Path(path).name} is missing 'name'")
    return raw


# A companion TOML alone is not enough to grant a relaxed policy: a sample
# could inherit one just by sharing a name. The CLI editor and the GUI's
# "Save app policy" action write this marker next to the TOML, recording an
# explicit human decision to trust that program.
TRUSTED_MARKER_SUFFIX = ".trusted"


def _file_sha256(file_path: Path) -> str | None:
    """
    Return the SHA256 of a file's contents, or None if it cannot be read.

    Used to bind a trust marker to the exact bytes the user approved.
    Returning None on any error means trust fails closed (§2.8): an
    unreadable or missing file is never treated as trusted.

    Args:
        file_path (Path): The file to hash.

    Returns:
        str | None: Lower-case hex digest, or None on any I/O error.

    """
    try:
        with open(file_path, "rb", buffering=0) as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError:
        return None


def mark_policy_trusted(file_path: Path, config_folder: Path | None = None) -> Path:
    """
    Record that the user explicitly configured a policy for this file.

    The marker stores the SHA256 of the approved file's contents, so trust
    is bound to the exact bytes the user saw - not merely to the file name.
    A different file that happens to share the stem (e.g. a later download
    named the same) does not inherit the approval.

    Args:
        file_path (Path): The file the policy belongs to.
        config_folder (Path | None): Policies folder; defaults to the user's.

    Returns:
        Path: The marker file that was written.

    """
    folder = Path(config_folder) if config_folder else SANDBOX_CONFIG_FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    marker = folder / f"{Path(file_path).stem}{TRUSTED_MARKER_SUFFIX}"
    digest = _file_sha256(file_path)
    body = "trusted by user configuration\n"
    if digest is not None:
        body += f"sha256={digest}\n"
    marker.write_text(body, encoding="utf-8")
    return marker


def is_policy_trusted(file_path: Path, config_folder: Path | None = None) -> bool:
    """
    Check whether the user explicitly trusted *this exact file*.

    The marker is bound to the approved file's content hash. Trust holds
    only when the marker exists, records a hash, and that hash matches the
    file being checked right now. A marker with no hash (written by an
    older build), an unreadable file, or any mismatch fails closed (§2.8):
    the file is treated as untrusted and clamped to detonate. The user can
    re-approve the file to refresh the marker.

    Args:
        file_path (Path): The file to check.
        config_folder (Path | None): Policies folder; defaults to the user's.

    Returns:
        bool: True only when the marker binds to this file's current bytes.

    """
    folder = Path(config_folder) if config_folder else SANDBOX_CONFIG_FOLDER
    marker = folder / f"{Path(file_path).stem}{TRUSTED_MARKER_SUFFIX}"
    try:
        lines = marker.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    stored = next(
        (
            line[len("sha256=") :].strip()
            for line in lines
            if line.startswith("sha256=")
        ),
        None,
    )
    if not stored:
        # Legacy marker without a bound hash: cannot be verified, so it
        # does not grant trust. Re-saving the policy writes a bound marker.
        return False
    return stored == _file_sha256(file_path)


def companion_policy_path(
    file_path: Path, config_folder: Path | None = None
) -> Path | None:
    """
    Find the companion policy TOML a file resolves against, if it exists.

    Both platforms resolve a per-file policy the same way: a TOML named
    after the file stem in the config folder wins, otherwise there is no
    companion and the caller falls back to the hard detonate default.

    Args:
        file_path (Path): The file the policy belongs to.
        config_folder (Path | None): Folder with saved policies;
            defaults to the sandbox config folder of the current user.

    Returns:
        Path | None: The companion file, or None when there is none.

    """
    folder = Path(config_folder) if config_folder else SANDBOX_CONFIG_FOLDER
    candidate = folder / f"{Path(file_path).stem}.toml"
    return candidate if candidate.exists() else None


def save_policy_staged(
    policy,
    file_name: str,
    config_folder: Path | None,
    to_toml: Callable,
    load: Callable,
) -> Path:
    """
    Write a policy into the config folder and prove it loads back.

    The file is named after the file stem the pipeline looks up, not
    after the policy name, so CoreBytes finds it again on the next run.
    The save is a full round trip: the file is written to a staging
    path, loaded back with the platform's own loader and the fields
    must match, so an editor can never save a policy that breaks the
    sandbox.

    Args:
        policy: The validated platform policy to save.
        file_name (str): The file stem the policy belongs to.
        config_folder (Path | None): Where to save; defaults to the
            sandbox config folder of the current user.
        to_toml (Callable): The platform renderer (policy_to_toml).
        load (Callable): The platform loader (load_policy).

    Returns:
        Path: The saved TOML file.

    Raises:
        PolicyError: If the saved file does not load back identical.
        OSError: If the file cannot be written.

    """
    folder = config_folder or SANDBOX_CONFIG_FOLDER
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{Path(file_name).stem}.toml"
    staging = folder / f".{Path(file_name).stem}.toml.staging"
    staging.write_text(to_toml(policy))

    try:
        reloaded = load(staging)
        if reloaded != policy or to_toml(reloaded) != to_toml(policy):
            raise PolicyError(f"policy {path.name} did not load back identical")
    except PolicyError:
        staging.unlink(missing_ok=True)
        raise
    return Path(staging.replace(path))
