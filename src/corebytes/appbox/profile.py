"""The app-box profile format and its fail-closed loader.

A profile is a declarative TOML description of how one everyday app should be
boxed: its binary, which paths it may read or write, whether it gets network and
devices, its D-Bus names, its resource limits and its display policy. Profiles
are **untrusted data** (CLAUDE.md §9): this loader validates every field,
resolves every path, rejects any key it does not recognise, and raises on
anything it cannot make safe, so a malformed or hostile profile fails closed and
never loosens confinement.

The loader produces a frozen :class:`Profile`; it does **not** launch anything.
The sandbox backend that turns a profile into a bubblewrap/seccomp/Landlock/
cgroups invocation is a separate, later component.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from corebytes.config.configs import (
    PROFILE_CPU_PERCENT_MAX,
    PROFILE_CPU_PERCENT_MIN,
    PROFILE_MEMORY_MB_MAX,
    PROFILE_MEMORY_MB_MIN,
    PROFILE_PIDS_MAX,
    PROFILE_PIDS_MIN,
)
from corebytes.config.constants import PROFILE_SCHEMA_VERSION

# The longest an app-box name may be. The name doubles as the cgroup instance id
# and the box folder name, so it must satisfy the helper's instance-id allowlist.
_NAME_MAX_LEN = 64

# The network modes a profile may ask for.
_NETWORK_MODES = frozenset({"on", "off", "allowlist"})

# Where a profile may say it came from.
_SOURCES = frozenset({"official", "user"})


class ProfileError(Exception):
    """A profile could not be loaded, parsed or trusted.

    Raised for a missing file, invalid TOML, a schema-version mismatch, an
    unknown key, a value out of range, or a path that cannot be resolved safely.
    Every one is fatal: the app box is not created (fail closed).
    """


@dataclass(frozen=True)
class FilesystemPolicy:
    """Which host paths the box may see.

    Attributes:
        read_only (tuple[Path, ...]): Absolute paths bound read-only.
        read_write (tuple[Path, ...]): Absolute paths bound read-write.
    """

    read_only: tuple[Path, ...]
    read_write: tuple[Path, ...]


@dataclass(frozen=True)
class NetworkPolicy:
    """The box's network stance.

    Attributes:
        mode (str): ``"on"``, ``"off"`` or ``"allowlist"``.
        allowlist (tuple[str, ...]): Hosts permitted when ``mode`` is
            ``"allowlist"`` (empty otherwise).
    """

    mode: str
    allowlist: tuple[str, ...]


@dataclass(frozen=True)
class DevicePolicy:
    """Which device classes the box may reach.

    Attributes:
        gpu (bool): Expose the GPU.
        audio (bool): Expose audio.
        input (bool): Expose input devices (keyboard/mouse/joystick).
    """

    gpu: bool
    audio: bool
    input: bool


@dataclass(frozen=True)
class ResourceLimits:
    """The box's resource caps.

    Attributes:
        memory_mb (int): Memory cap in MiB.
        pids (int): Maximum number of processes.
        cpu_percent (int): CPU cap as a percentage of one core.
    """

    memory_mb: int
    pids: int
    cpu_percent: int


@dataclass(frozen=True)
class DisplayPolicy:
    """How the box reaches the display server.

    Attributes:
        prefer_wayland (bool): Use Wayland when available.
        allow_x11 (bool): Permit X11 (which lets an app read other windows and
            keystrokes); shown to the user as a warning by the GUI.
    """

    prefer_wayland: bool
    allow_x11: bool


@dataclass(frozen=True)
class Profile:
    """A validated, resolved app-box profile.

    Every field has been type-checked, range-checked and (for paths) resolved to
    an absolute location. Constructing a ``Profile`` by hand bypasses that; use
    :func:`load_profile`.

    Attributes:
        schema_version (int): The profile format version (equals
            ``PROFILE_SCHEMA_VERSION``).
        name (str): The box id (cgroup instance / folder name).
        display_name (str): Human-facing name.
        binary (str): The app's binary (name or absolute path).
        source (str): ``"official"`` (signed) or ``"user"``.
        filesystem (FilesystemPolicy): Path bindings.
        network (NetworkPolicy): Network stance.
        devices (DevicePolicy): Device exposure.
        dbus_names (tuple[str, ...]): Permitted D-Bus names.
        limits (ResourceLimits): Resource caps.
        display (DisplayPolicy): Display policy.
    """

    schema_version: int
    name: str
    display_name: str
    binary: str
    source: str
    filesystem: FilesystemPolicy
    network: NetworkPolicy
    devices: DevicePolicy
    dbus_names: tuple[str, ...]
    limits: ResourceLimits
    display: DisplayPolicy


def load_profile(path: str | Path) -> Profile:
    """Load, parse and fully validate a profile from a TOML file.

    Args:
        path (str | Path): The profile file.

    Returns:
        Profile: The validated, resolved profile.

    Raises:
        ProfileError: The file is missing, is not valid TOML, or fails any
            validation rule (schema mismatch, unknown key, bad value, unsafe
            path). The profile is never partially accepted.
    """
    file = Path(path)
    try:
        raw = file.read_bytes()
    except OSError as exc:
        raise ProfileError(f"cannot read profile {file}: {exc}") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ProfileError(f"invalid TOML in {file}: {exc}") from exc
    return _from_mapping(data)


def _from_mapping(data: dict[str, Any]) -> Profile:
    """Build a :class:`Profile` from a parsed TOML mapping, validating all of it.

    Args:
        data (dict[str, Any]): The parsed top-level table.

    Returns:
        Profile: The validated profile.

    Raises:
        ProfileError: On any invalid or unrecognised content.
    """
    _reject_unknown(
        data,
        {
            "schema_version",
            "name",
            "display_name",
            "binary",
            "source",
            "filesystem",
            "network",
            "devices",
            "dbus",
            "limits",
            "display",
        },
        "profile",
    )

    # A version we do not understand is a parse error, never guessed at.
    version = _int(data, "schema_version", "profile")
    if version != PROFILE_SCHEMA_VERSION:
        raise ProfileError(
            f"profile schema_version {version} != supported {PROFILE_SCHEMA_VERSION}"
        )

    name = _name(_str(data, "name", "profile"))
    display_name = _str(data, "display_name", "profile")
    binary = _nonempty(_str(data, "binary", "profile"), "binary")
    source = _str(data, "source", "profile")
    if source not in _SOURCES:
        raise ProfileError(f"profile source must be one of {sorted(_SOURCES)}")

    return Profile(
        schema_version=version,
        name=name,
        display_name=display_name,
        binary=binary,
        source=source,
        filesystem=_filesystem(_table(data, "filesystem")),
        network=_network(_table(data, "network")),
        devices=_devices(_table(data, "devices")),
        dbus_names=_dbus(_table(data, "dbus")),
        limits=_limits(_table(data, "limits")),
        display=_display(_table(data, "display")),
    )


# --- section validators ------------------------------------------------------


def _filesystem(table: dict[str, Any]) -> FilesystemPolicy:
    """Validate and resolve the ``[filesystem]`` table."""
    _reject_unknown(table, {"read_only", "read_write"}, "filesystem")
    return FilesystemPolicy(
        read_only=_paths(table.get("read_only", []), "filesystem.read_only"),
        read_write=_paths(table.get("read_write", []), "filesystem.read_write"),
    )


def _network(table: dict[str, Any]) -> NetworkPolicy:
    """Validate the ``[network]`` table."""
    _reject_unknown(table, {"mode", "allowlist"}, "network")
    mode = _str(table, "mode", "network")
    if mode not in _NETWORK_MODES:
        raise ProfileError(f"network.mode must be one of {sorted(_NETWORK_MODES)}")
    allowlist = _str_list(table.get("allowlist", []), "network.allowlist")
    # An allowlist only makes sense in allowlist mode; a stray one in on/off mode
    # is a mistake we refuse rather than silently ignore.
    if mode == "allowlist" and not allowlist:
        raise ProfileError("network.mode is 'allowlist' but no hosts are listed")
    if mode != "allowlist" and allowlist:
        raise ProfileError("network.allowlist is only valid when mode='allowlist'")
    return NetworkPolicy(mode=mode, allowlist=allowlist)


def _devices(table: dict[str, Any]) -> DevicePolicy:
    """Validate the ``[devices]`` table (all default off: least privilege)."""
    _reject_unknown(table, {"gpu", "audio", "input"}, "devices")
    return DevicePolicy(
        gpu=_bool(table, "gpu", "devices", default=False),
        audio=_bool(table, "audio", "devices", default=False),
        input=_bool(table, "input", "devices", default=False),
    )


def _dbus(table: dict[str, Any]) -> tuple[str, ...]:
    """Validate the ``[dbus]`` table and return its names."""
    _reject_unknown(table, {"names"}, "dbus")
    return _str_list(table.get("names", []), "dbus.names")


def _limits(table: dict[str, Any]) -> ResourceLimits:
    """Validate the ``[limits]`` table against the configured bounds."""
    _reject_unknown(table, {"memory_mb", "pids", "cpu_percent"}, "limits")
    return ResourceLimits(
        memory_mb=_bounded(
            _int(table, "memory_mb", "limits"),
            PROFILE_MEMORY_MB_MIN,
            PROFILE_MEMORY_MB_MAX,
            "limits.memory_mb",
        ),
        pids=_bounded(
            _int(table, "pids", "limits"),
            PROFILE_PIDS_MIN,
            PROFILE_PIDS_MAX,
            "limits.pids",
        ),
        cpu_percent=_bounded(
            _int(table, "cpu_percent", "limits"),
            PROFILE_CPU_PERCENT_MIN,
            PROFILE_CPU_PERCENT_MAX,
            "limits.cpu_percent",
        ),
    )


def _display(table: dict[str, Any]) -> DisplayPolicy:
    """Validate the ``[display]`` table (Wayland preferred, X11 opt-in)."""
    _reject_unknown(table, {"prefer_wayland", "allow_x11"}, "display")
    return DisplayPolicy(
        prefer_wayland=_bool(table, "prefer_wayland", "display", default=True),
        allow_x11=_bool(table, "allow_x11", "display", default=False),
    )


# --- field helpers -----------------------------------------------------------


def _reject_unknown(table: dict[str, Any], allowed: set[str], ctx: str) -> None:
    """Fail if `table` has any key outside `allowed` (profiles are untrusted)."""
    if not isinstance(table, dict):
        raise ProfileError(f"{ctx} must be a table")
    extra = set(table) - allowed
    if extra:
        raise ProfileError(f"unknown key(s) in {ctx}: {sorted(extra)}")


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    """Return a sub-table (an absent one is treated as empty)."""
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ProfileError(f"{key} must be a table")
    return value


def _str(table: dict[str, Any], key: str, ctx: str) -> str:
    """Require `key` in `table` to be a string."""
    if key not in table:
        raise ProfileError(f"{ctx} is missing required key '{key}'")
    value = table[key]
    if not isinstance(value, str):
        raise ProfileError(f"{ctx}.{key} must be a string")
    return value


def _int(table: dict[str, Any], key: str, ctx: str) -> int:
    """Require `key` in `table` to be an integer (bool is not an int here)."""
    if key not in table:
        raise ProfileError(f"{ctx} is missing required key '{key}'")
    value = table[key]
    # bool is a subclass of int in Python; reject it so `true` is never a number.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProfileError(f"{ctx}.{key} must be an integer")
    return value


def _bool(table: dict[str, Any], key: str, ctx: str, *, default: bool) -> bool:
    """Return a boolean `key`, defaulting when absent."""
    if key not in table:
        return default
    value = table[key]
    if not isinstance(value, bool):
        raise ProfileError(f"{ctx}.{key} must be a boolean")
    return value


def _nonempty(value: str, ctx: str) -> str:
    """Require a non-empty string with no NUL."""
    if not value or "\x00" in value:
        raise ProfileError(f"{ctx} must be a non-empty string without NUL")
    return value


def _name(value: str) -> str:
    """Validate the box name against the helper's instance-id allowlist.

    The name is reused as the cgroup instance id and the box folder, so it must
    be safe in both: ASCII lowercase letters, digits and ``-`` only, non-empty,
    no leading ``-``, at most 64 characters.

    Args:
        value (str): The raw name.

    Returns:
        str: The validated name.

    Raises:
        ProfileError: If the name is empty, too long, or has a bad character.
    """
    if not value or len(value) > _NAME_MAX_LEN:
        raise ProfileError(f"name must be 1..{_NAME_MAX_LEN} characters")
    if value.startswith("-"):
        raise ProfileError("name must not start with '-'")
    if not all(c.islower() and c.isascii() or c.isdigit() or c == "-" for c in value):
        raise ProfileError("name may use only a-z, 0-9 and '-'")
    return value


def _bounded(value: int, low: int, high: int, ctx: str) -> int:
    """Require `low <= value <= high`."""
    if not low <= value <= high:
        raise ProfileError(f"{ctx} must be in [{low}, {high}], got {value}")
    return value


def _str_list(value: Any, ctx: str) -> tuple[str, ...]:
    """Validate a list of non-empty strings."""
    if not isinstance(value, list):
        raise ProfileError(f"{ctx} must be a list")
    items: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or not entry or "\x00" in entry:
            raise ProfileError(f"{ctx} entries must be non-empty strings without NUL")
        items.append(entry)
    return tuple(items)


def _paths(value: Any, ctx: str) -> tuple[Path, ...]:
    """Validate and resolve a list of path strings to absolute paths.

    ``~`` is expanded; a path that is not absolute afterwards, or that contains a
    ``..`` component, is rejected (a profile must not reach outside what it names,
    and the loader never silently rewrites intent).

    Args:
        value (Any): The raw list of path strings.
        ctx (str): Where it came from, for error messages.

    Returns:
        tuple[Path, ...]: The resolved absolute paths.

    Raises:
        ProfileError: On a non-list, a non-string entry, a relative path, or a
            ``..`` traversal.
    """
    if not isinstance(value, list):
        raise ProfileError(f"{ctx} must be a list")
    resolved: list[Path] = []
    for entry in value:
        if not isinstance(entry, str) or not entry or "\x00" in entry:
            raise ProfileError(f"{ctx} entries must be non-empty strings without NUL")
        path = Path(entry).expanduser()
        if ".." in path.parts:
            raise ProfileError(f"{ctx} path '{entry}' must not contain '..'")
        if not path.is_absolute():
            raise ProfileError(f"{ctx} path '{entry}' must be absolute")
        resolved.append(path)
    return tuple(resolved)
