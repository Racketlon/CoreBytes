"""``corebytes settings`` - view and change the user-tunable settings.

This is the CLI view over :mod:`corebytes.config.settings` (the GUI Settings tab
is the other view - invariant 6). It lets the user list the curated allowlist of
tunables, read one, change one, or reset to the shipped defaults. Everything it
can touch is bounded and detection/perf-only; it can never reach a confinement
knob, because it can only act on settings that exist in the registry.

Usage::

    corebytes settings                     # list every setting and its value
    corebytes settings list
    corebytes settings get <id>
    corebytes settings set <id> <value>
    corebytes settings reset <id>
    corebytes settings reset-all
    corebytes settings path                # print the settings file location

Kept dependency-light (plain stdout, no rich) so the thin entry dispatcher can
reach it without pulling in the analysis stack.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

from corebytes.config import settings as settings_mod
from corebytes.config.constants import SETTINGS_PATH


def _defaults(config_key: str) -> Any:
    """Return a shipped default for a settings spec's config key.

    Imported lazily so listing settings does not drag configs in until needed
    (and so this module has no import cycle with configs).

    Args:
        config_key (str): The configs.py global name a setting overrides.

    Returns:
        Any: The default value configs currently exposes for that key.
    """
    from corebytes.config import configs

    return getattr(configs, config_key)


def _fmt(value: Any) -> str:
    """Format a setting value for display (trim a float's trailing zeros).

    Args:
        value (Any): The value to show.

    Returns:
        str: A compact string form.
    """
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def _list() -> int:
    """Print every setting, grouped, with its effective value and default.

    Returns:
        int: 0.
    """
    rows = settings_mod.effective(_defaults)
    width = max((len(r["id"]) for r in rows), default=0)
    current_group = None
    for row in sorted(rows, key=lambda r: (r["group"], r["id"])):
        if row["group"] != current_group:
            current_group = row["group"]
            print(f"\n[{current_group}]")
        mark = "*" if row["overridden"] else " "
        suffix = f"  (default {_fmt(row['default'])})" if row["overridden"] else ""
        print(
            f" {mark} {row['id']:<{width}}  {_fmt(row['value'])}{suffix}"
            f"\n     {row['help']}"
        )
    print(
        "\n* = changed from the shipped default. "
        "Use 'corebytes settings reset <id>' to restore one."
    )
    return 0


def _get(setting_id: str) -> int:
    """Print the effective value of one setting.

    Args:
        setting_id (str): The setting id.

    Returns:
        int: 0 on success, 1 if the id is unknown.
    """
    try:
        spec = settings_mod.spec_for(setting_id)
    except settings_mod.SettingsError as exc:
        print(f"corebytes settings: {exc}", file=sys.stderr)
        return 1
    value = settings_mod.get_value(setting_id, _defaults(spec.config_key))
    print(_fmt(value))
    return 0


def _set(setting_id: str, raw_value: str) -> int:
    """Validate and persist one setting override.

    Args:
        setting_id (str): The setting id.
        raw_value (str): The new value as typed on the command line.

    Returns:
        int: 0 on success, 1 on an unknown id or an out-of-bounds value.
    """
    try:
        stored = settings_mod.set_value(setting_id, raw_value)
    except settings_mod.SettingsError as exc:
        print(f"corebytes settings: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"corebytes settings: could not save: {exc}", file=sys.stderr)
        return 1
    print(f"{setting_id} = {_fmt(stored)}")
    return 0


def _reset(setting_id: str) -> int:
    """Clear one setting override, restoring the shipped default.

    Args:
        setting_id (str): The setting id.

    Returns:
        int: 0 on success, 1 on an unknown id or a write error.
    """
    try:
        settings_mod.reset_value(setting_id)
    except settings_mod.SettingsError as exc:
        print(f"corebytes settings: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"corebytes settings: could not save: {exc}", file=sys.stderr)
        return 1
    print(f"{setting_id} reset to default")
    return 0


def _monitors() -> int:
    """List the user's custom monitorings and any that failed to load.

    Returns:
        int: 0 if every file is valid, 1 if any custom monitor file is invalid
        (so a script can tell the config is broken).
    """
    from corebytes.config.constants import MONITOR_DIR
    from corebytes.monitoring import monitor_config

    monitors = monitor_config.load_custom_monitors()
    errors = monitor_config.load_errors()

    print(f"custom monitor folder: {MONITOR_DIR}")
    if not monitors and not errors:
        print(
            "  (no custom monitorings; drop a <name>.toml here - see "
            "docs/monitoring to extend detection)"
        )
    for mon in monitors:
        state = "enabled " if mon.enabled else "disabled"
        intents = ",".join(mon.intents)
        print(f"  [{state}] {mon.name}  ({mon.platform}, {intents})")
        print(f"            {mon.reason}")
    for path, message in errors:
        print(f"  [INVALID] {path.name}: {message}")
    return 1 if errors else 0


def _reset_all() -> int:
    """Clear every known override.

    Returns:
        int: 0 on success, 1 on a write error.
    """
    try:
        settings_mod.reset_all()
    except OSError as exc:
        print(f"corebytes settings: could not save: {exc}", file=sys.stderr)
        return 1
    print("all settings reset to defaults")
    return 0


def run_cli(argv: list[str]) -> int:
    """Dispatch ``corebytes settings`` arguments.

    Args:
        argv (list[str]): Arguments after the ``settings`` keyword.

    Returns:
        int: A process exit status (0 on success, non-zero on error).
    """
    parser = argparse.ArgumentParser(prog="corebytes settings", add_help=True)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("list", help="list every setting and its value")
    sub.add_parser("path", help="print the settings file location")
    sub.add_parser("reset-all", help="reset every setting to its default")
    sub.add_parser(
        "monitors", help="list the user's custom monitorings and any config errors"
    )
    p_get = sub.add_parser("get", help="print one setting's value")
    p_get.add_argument("id")
    p_set = sub.add_parser("set", help="change one setting")
    p_set.add_argument("id")
    p_set.add_argument("value")
    p_reset = sub.add_parser("reset", help="reset one setting to its default")
    p_reset.add_argument("id")

    parsed = parser.parse_args(argv)
    command = parsed.command or "list"

    if command == "list":
        return _list()
    if command == "path":
        print(SETTINGS_PATH)
        return 0
    if command == "get":
        return _get(parsed.id)
    if command == "set":
        return _set(parsed.id, parsed.value)
    if command == "reset":
        return _reset(parsed.id)
    if command == "reset-all":
        return _reset_all()
    if command == "monitors":
        return _monitors()
    # argparse covers the rest; defensive default.
    parser.print_help()
    return 1
