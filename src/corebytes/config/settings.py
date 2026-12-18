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
