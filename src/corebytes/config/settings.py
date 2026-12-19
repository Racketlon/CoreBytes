"""User-tunable settings: a curated, fail-closed override layer over configs.py.

Phase 4. CoreBytes ships sensible defaults in :mod:`corebytes.config.configs`
(invariant 7: that is the single *tunable* file). This module lets the user
change a **curated allowlist** of those tunables - the entropy level, the Hybrid
Analysis timeout, a few perf knobs - and persist the choice in
``~/.corebytes/settings.json``, editable from the CLI (``corebytes settings``)
and the GUI Settings tab. The CLI and GUI are two views over this one module
(invariant 6).

Security boundaries that make this safe to expose:

* **Allowlist only.** Only the keys in :data:`REGISTRY` can be overridden. The
  list deliberately excludes every confinement knob - the human gate, the seccomp
  lists, policy resolution, sandbox paths - so no setting can weaken containment
  (invariant 1). A key not in the registry is ignored.
* **Bounded.** Every override is range- or choice-checked against the spec before
  it is applied or saved. An out-of-range or wrong-typed value is rejected, never
  clamped silently into a confinement-relevant state.
* **User config, never a sample.** Settings are read from the user's own file at
  startup, never from an analysed file (invariant 3). Applying them is a plain
  value substitution in configs.py; it changes *detection sensitivity and
  timeouts*, never what the sandbox allows.
* **Fail closed.** A missing, unreadable or corrupt settings file, or any single
  invalid entry, falls back to the shipped default (invariant 8). Applying
  overrides at import time never raises - a bug here must not break config load.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

from corebytes.config.constants import SETTINGS_PATH

# Shannon entropy of a byte stream is in [0, 8]; thresholds live in that range.
_ENTROPY_MAX = 8.0


class SettingsError(Exception):
    """A settings operation failed: unknown key, or a value out of its bounds.

    Raised by the *interactive* paths (``set``/``reset`` from the CLI or GUI) so
    the user sees why a change was refused. The *startup* path never raises - it
    skips a bad entry and keeps the default (fail closed).
    """


@dataclass(frozen=True)
class SettingSpec:
    """One user-tunable setting: how to name, validate and apply it.

    Attributes:
        id (str): The stable, user-facing id used on the CLI and in the JSON
            file (e.g. ``"entropy_threshold"``). Never changes once shipped.
        config_key (str): The name of the global in :mod:`configs` this setting
            overrides (e.g. ``"THRESHOLD"``). This is the allowlist entry: only a
            config global named here can ever be changed by a user.
        kind (str): ``"int"``, ``"float"`` or ``"bool"`` - the value's type.
        minimum (float | None): Inclusive lower bound for a numeric setting.
        maximum (float | None): Inclusive upper bound for a numeric setting.
        group (str): A short category for grouping in the CLI/GUI listing.
        help (str): One-line human description of what the setting does.
    """

    id: str
    config_key: str
    kind: str
    minimum: float | None
    maximum: float | None
    group: str
    help: str

    def coerce(self, value: Any) -> int | float | bool:
        """Coerce and validate a raw value against this spec.

        Args:
            value (Any): The candidate value (from JSON, the CLI, or the GUI).

        Returns:
            int | float | bool: The validated, correctly-typed value.

        Raises:
            SettingsError: The value is the wrong type or outside the bounds.
        """
        if self.kind == "bool":
            if isinstance(value, bool):
                return value
            # Accept the common textual forms the CLI/GUI may hand us.
            text = str(value).strip().lower()
            if text in ("true", "1", "yes", "on"):
                return True
            if text in ("false", "0", "no", "off"):
                return False
            raise SettingsError(f"{self.id}: expected a true/false value")

        # Numeric: reject bool (a bool is an int in Python, but not meant here).
        if isinstance(value, bool):
            raise SettingsError(f"{self.id}: expected a number, got a boolean")
        try:
            number: int | float = int(value) if self.kind == "int" else float(value)
        except (TypeError, ValueError) as exc:
            raise SettingsError(f"{self.id}: not a valid {self.kind}") from exc
        if self.minimum is not None and number < self.minimum:
            raise SettingsError(f"{self.id}: below the minimum {self.minimum}")
        if self.maximum is not None and number > self.maximum:
            raise SettingsError(f"{self.id}: above the maximum {self.maximum}")
        return number


# The allowlist. Only detection-sensitivity and timeout/perf knobs - never a
# confinement value. Adding a row here is a deliberate decision to let users
# change that configs.py value; omitting one keeps it fixed.
REGISTRY: tuple[SettingSpec, ...] = (
    SettingSpec(
        "entropy_threshold",
        "THRESHOLD",
        "float",
        0.0,
        _ENTROPY_MAX,
        "static",
        "Entropy cut-off for flagging a high-entropy (packed/encoded) section.",
    ),
    SettingSpec(
        "pe_section_entropy",
        "PE_SECTION_HIGH_ENTROPY_THRESHOLD",
        "float",
        0.0,
        _ENTROPY_MAX,
        "static",
        "Entropy at which a PE section is reported as high-entropy.",
    ),
    SettingSpec(
        "packer_exec_entropy",
        "PACKER_EXEC_ENTROPY_THRESHOLD",
        "float",
        0.0,
        _ENTROPY_MAX,
        "static",
        "Entropy at which an executable section counts as a packer hint.",
    ),
    SettingSpec(
        "ha_timeout_seconds",
        "HYBRID_ANALYSIS_MAX_WAIT_TIME",
        "int",
        0,
        60 * 60,
        "dynamic",
        "How long (s) to wait for a Hybrid Analysis report before moving on.",
    ),
    SettingSpec(
        "ha_check_interval",
        "HYBRID_ANALYSIS_CHECK_INTERVAL",
        "int",
        1,
        60,
        "dynamic",
        "How often (s) to poll Hybrid Analysis for a finished report.",
    ),
    SettingSpec(
        "network_timeout",
        "NETWORK_CONNECTIVITY_TIMEOUT",
        "int",
        1,
        30,
        "network",
        "Timeout (s) for the pre-flight internet-connectivity probe.",
    ),
    SettingSpec(
        "helper_timeout",
        "HELPER_TIMEOUT_SECONDS",
        "float",
        0.5,
        60.0,
        "sandbox",
        "Timeout (s) the privileged-helper client waits before failing closed.",
    ),
    SettingSpec(
        "daemon_poll_interval",
        "DAEMON_POLL_INTERVAL_SECONDS",
        "float",
        1.0,
        3600.0,
        "daemon",
        "How often (s) the downloads-triage daemon polls the watched folders.",
    ),
    SettingSpec(
        "report_tail_lines",
        "REPORT_TAIL_LINES",
        "int",
        0,
        500,
        "report",
        "How many lines from the evidence log's end a report shows verbatim.",
    ),
)

# id -> spec, built once. The registry is small and fixed at import.
_BY_ID: dict[str, SettingSpec] = {spec.id: spec for spec in REGISTRY}


def spec_for(setting_id: str) -> SettingSpec:
    """Return the spec for a setting id, or raise if it is not in the allowlist.

    Args:
        setting_id (str): The user-facing setting id.

    Returns:
        SettingSpec: The matching spec.

    Raises:
        SettingsError: No setting with that id exists (so it can never be set).
    """
    spec = _BY_ID.get(setting_id)
    if spec is None:
        raise SettingsError(f"unknown setting '{setting_id}'")
    return spec


def load_raw() -> dict[str, Any]:
    """Read the raw settings file, failing closed to an empty mapping.

    Returns:
        dict[str, Any]: The parsed JSON object, or ``{}`` if the file is
        missing, unreadable, not JSON, or not a JSON object. Unknown keys are
        kept here (as data); they are filtered out wherever the registry is
        consulted, so an unknown key is simply inert, never applied.
    """
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_raw(data: dict[str, Any]) -> None:
    """Write the settings file atomically.

    Args:
        data (dict[str, Any]): The full settings mapping to persist.

    Returns:
        None.

    Raises:
        OSError: The file could not be written.
    """
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = SETTINGS_PATH.with_suffix(SETTINGS_PATH.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")
    tmp.replace(SETTINGS_PATH)


def get_value(setting_id: str, default: Any = None) -> Any:
    """Return the user's override for a setting, or ``default`` if unset/invalid.

    Args:
        setting_id (str): The setting id.
        default (Any): The value to return when there is no valid override.

    Returns:
        Any: The validated override value, else ``default``.
    """
    spec = spec_for(setting_id)
    raw = load_raw().get(setting_id)
    if raw is None:
        return default
    try:
        return spec.coerce(raw)
    except SettingsError:
        return default


def set_value(setting_id: str, value: Any) -> int | float | bool:
    """Validate and persist one setting override.

    Args:
        setting_id (str): The setting id (must be in the allowlist).
        value (Any): The new value (validated against the spec).

    Returns:
        int | float | bool: The stored, validated value.

    Raises:
        SettingsError: The id is unknown or the value is out of bounds.
        OSError: The settings file could not be written.
    """
    spec = spec_for(setting_id)
    coerced = spec.coerce(value)
    data = load_raw()
    data[setting_id] = coerced
    save_raw(data)
    return coerced


def reset_value(setting_id: str) -> None:
    """Remove one setting override, restoring the shipped default.

    Args:
        setting_id (str): The setting id to clear.

    Returns:
        None.

    Raises:
        SettingsError: The id is unknown.
        OSError: The settings file could not be written.
    """
    spec_for(setting_id)  # validate the id even when clearing
    data = load_raw()
    if data.pop(setting_id, None) is not None:
        save_raw(data)


def reset_all() -> None:
    """Remove every known override, keeping any unrelated keys untouched.

    Returns:
        None.

    Raises:
        OSError: The settings file could not be written.
    """
    data = load_raw()
    changed = False
    for setting_id in _BY_ID:
        if data.pop(setting_id, None) is not None:
            changed = True
    if changed:
        save_raw(data)


def effective(defaults: Callable[[str], Any]) -> list[dict[str, Any]]:
    """Describe every setting's current effective state for a listing.

    Args:
        defaults (Callable[[str], Any]): A function mapping a spec's
            ``config_key`` to its shipped default value (the caller passes one
            that reads :mod:`configs`, so this module stays import-cycle free).

    Returns:
        list[dict[str, Any]]: One entry per registry setting, each with ``id``,
        ``group``, ``help``, ``default``, ``value`` (the effective value) and
        ``overridden`` (whether the user set it).
    """
    raw = load_raw()
    rows: list[dict[str, Any]] = []
    for spec in REGISTRY:
        default = defaults(spec.config_key)
        overridden = False
        value = default
        if spec.id in raw:
            try:
                value = spec.coerce(raw[spec.id])
                overridden = True
            except SettingsError:
                # A corrupt entry shows as not-overridden; the default stands.
                value = default
        rows.append(
            {
                "id": spec.id,
                "group": spec.group,
                "help": spec.help,
                "default": default,
                "value": value,
                "overridden": overridden,
            }
        )
    return rows


def apply_user_overrides(namespace: dict[str, Any]) -> dict[str, Any]:
    """Apply validated user overrides onto the configs module namespace.

    Called once at the end of :mod:`configs` import, before any consumer binds a
    tunable. For each allowlist setting the user has overridden with a valid
    value, this rebinds ``namespace[spec.config_key]`` to it; the type of the
    shipped default is used to coerce (so an int default stays int). A missing
    file, an unknown key, or any single invalid value is skipped and the shipped
    default stands.

    This function **never raises**: a failure here must not break config loading
    (fail closed, invariant 8).

    Args:
        namespace (dict[str, Any]): The configs module's ``globals()``.

    Returns:
        dict[str, Any]: The overrides actually applied, as ``{id: value}`` (for
        optional diagnostics; callers may ignore it).
    """
    applied: dict[str, Any] = {}
    try:
        raw = load_raw()
    except Exception:  # defensive: load_raw already fails closed, but be sure
        return applied
    for spec in REGISTRY:
        if spec.id not in raw or spec.config_key not in namespace:
            continue
        try:
            value = spec.coerce(raw[spec.id])
        except SettingsError:
            # Invalid override: keep the shipped default (fail closed).
            continue
        namespace[spec.config_key] = value
        applied[spec.id] = value
    return applied


# ---------------------------------------------------------------------------
# Per-instance and global runtime-monitor selection.
#
# Separate from the scalar REGISTRY above because it is a different shape: not a
# single tunable value but a set of on/off choices keyed by monitor name, with a
# global default and optional per-instance overrides. Stored under the top-level
# ``"monitors"`` key of the same settings.json so the CLI and GUI stay one view
# (invariant 6):
#
#     "monitors": {
#         "global":    {"SnortMonitor": false},
#         "instances": {"<instance-id>": {"SnortMonitor": true}}
#     }
#
# Security posture:
#   * This selects which *observers* run; it never touches confinement. Turning a
#     monitor off reduces detection sensitivity (like lowering an entropy
#     threshold), never what the sandbox allows (invariant 1).
#   * Default is ENABLED. A monitor is off only when the user explicitly set it
#     false, so a malformed or missing section can never silently hide a monitor -
#     the direction that fails safe for detection is "on" (invariant 8).
#   * A disabled monitor is reported as disabled by the CLI/GUI, never dropped
#     silently, so the user always knows what was and was not watching.
# ---------------------------------------------------------------------------

_MONITORS_KEY = "monitors"
_GLOBAL_KEY = "global"
_INSTANCES_KEY = "instances"
# A monitor name is a built-in class name ("SignalMonitor"), a plugin folder name
# ("SnortMonitor"), or "folder:ClassName" when one folder defines several. Bound
# and restrict so a crafted settings file cannot produce an unreadable key.
_MONITOR_NAME_MAX_LEN = 96


def _valid_monitor_name(name: str) -> bool:
    """Whether a string is an acceptable monitor id for the selection map.

    Args:
        name (str): The candidate monitor name.

    Returns:
        bool: True if 1..96 ascii letters, digits, ``-``, ``_`` or ``:``.
    """
    if not name or len(name) > _MONITOR_NAME_MAX_LEN:
        return False
    return all(c.isascii() and (c.isalnum() or c in "-_:") for c in name)


def _monitor_section() -> dict[str, Any]:
    """Return the ``monitors`` mapping from settings, failing closed to empty.

    Returns:
        dict[str, Any]: The parsed ``monitors`` object, or ``{}`` when it is
        absent or not a JSON object.
    """
    section = load_raw().get(_MONITORS_KEY)
    return section if isinstance(section, dict) else {}


def _scope_map(section: dict[str, Any], key: str) -> dict[str, Any]:
    """Return a sub-mapping of the monitors section, failing closed to empty.

    Args:
        section (dict[str, Any]): The ``monitors`` section.
        key (str): ``"global"`` or an entry under ``"instances"``.

    Returns:
        dict[str, Any]: The sub-mapping, or ``{}`` if missing or not an object.
    """
    value = section.get(key)
    return value if isinstance(value, dict) else {}


def monitor_enabled(name: str, instance: str | None = None) -> bool:
    """Resolve whether a monitor is active, for a global or per-instance run.

    Resolution order, first match wins: the per-instance override (when an
    instance id is given and names this monitor), then the global override, then
    the default of enabled. Only an explicit ``false`` disables a monitor.

    Args:
        name (str): The monitor id (built-in class name or plugin name).
        instance (str | None): The instance id of this run, or None for a plain
            one-shot detonation (which consults only the global scope).

    Returns:
        bool: True if the monitor should run for this run.
    """
    section = _monitor_section()
    if instance is not None:
        per_instance = _scope_map(section, _INSTANCES_KEY).get(instance)
        if isinstance(per_instance, dict) and isinstance(per_instance.get(name), bool):
            return per_instance[name]
    global_map = _scope_map(section, _GLOBAL_KEY)
    if isinstance(global_map.get(name), bool):
        return global_map[name]
    return True  # default: a present monitor runs unless explicitly disabled


def set_monitor(name: str, enabled: bool, instance: str | None = None) -> None:
    """Persist an on/off choice for a monitor, globally or for one instance.

    Args:
        name (str): The monitor id (validated).
        enabled (bool): Whether the monitor should run.
        instance (str | None): The instance id to scope the choice to, or None to
            set the global default.

    Returns:
        None.

    Raises:
        SettingsError: The monitor name is not a valid id.
        OSError: The settings file could not be written.
    """
    if not _valid_monitor_name(name):
        raise SettingsError(f"invalid monitor name '{name}'")
    data = load_raw()
    section = data.get(_MONITORS_KEY)
    if not isinstance(section, dict):
        section = {}
    if instance is None:
        scope = section.get(_GLOBAL_KEY)
        if not isinstance(scope, dict):
            scope = {}
        scope[name] = bool(enabled)
        section[_GLOBAL_KEY] = scope
    else:
        instances = section.get(_INSTANCES_KEY)
        if not isinstance(instances, dict):
            instances = {}
        scope = instances.get(instance)
        if not isinstance(scope, dict):
            scope = {}
        scope[name] = bool(enabled)
        instances[instance] = scope
        section[_INSTANCES_KEY] = instances
    data[_MONITORS_KEY] = section
    save_raw(data)


def reset_monitor(name: str, instance: str | None = None) -> None:
    """Remove an on/off choice for a monitor, restoring the default (enabled).

    Args:
        name (str): The monitor id to clear.
        instance (str | None): The instance scope to clear it from, or None for
            the global scope.

    Returns:
        None.

    Raises:
        OSError: The settings file could not be written.
    """
    data = load_raw()
    section = data.get(_MONITORS_KEY)
    if not isinstance(section, dict):
        return
    scope_key = _GLOBAL_KEY if instance is None else instance
    container = (
        section
        if instance is None
        else (
            section.get(_INSTANCES_KEY)
            if isinstance(section.get(_INSTANCES_KEY), dict)
            else {}
        )
    )
    scope = container.get(scope_key)
    if isinstance(scope, dict) and scope.pop(name, None) is not None:
        save_raw(data)


def monitor_overrides(instance: str | None = None) -> dict[str, bool]:
    """Return the explicit on/off overrides in effect, for a listing.

    Args:
        instance (str | None): An instance id to merge over the global scope, or
            None for just the global scope.

    Returns:
        dict[str, bool]: ``{name: enabled}`` of the explicit choices (per-instance
        over global). Monitors with no explicit choice are absent (they default to
        enabled).
    """
    section = _monitor_section()
    merged: dict[str, bool] = {
        k: v for k, v in _scope_map(section, _GLOBAL_KEY).items() if isinstance(v, bool)
    }
    if instance is not None:
        for k, v in _scope_map(section, _INSTANCES_KEY).get(instance, {}).items():
            if isinstance(v, bool):
                merged[k] = v
    return merged
