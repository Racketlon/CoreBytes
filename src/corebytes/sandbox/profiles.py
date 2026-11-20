"""
Shared sandbox profile helpers used by both the CLI and the GUI.

This module deliberately has no GUI import: the public CLI bundle excludes
``corebytes.gui``, so profile commands must live outside it.
"""

import re
from dataclasses import fields
from pathlib import Path

from corebytes.config.configs import SANDBOX_CONFIG_FOLDER
from corebytes.config.constants import PROFILE_NAME_PATTERN
from corebytes.sandbox.handler import policy_for_host
from corebytes.sandbox.policy import INTENTS, TRUSTED_MARKER_SUFFIX

RESERVED_PROFILES = frozenset(INTENTS)


def _folder(config_folder=None) -> Path:
    """
    The policy folder an operation works on (injectable for tests).
    """
    return Path(config_folder) if config_folder else Path(SANDBOX_CONFIG_FOLDER)


def _is_app_policy(path: Path) -> bool:
    """
    A TOML is a per-app policy when its trusted marker exists.

    Companion policies are created by "Save app policy" (GUI) or by the
    policy editor (CLI); both write a ``.trusted`` marker next to the TOML.
    Reusable profiles never have one. The marker is therefore the single
    source of truth for which section of the GUI a file belongs to.

    Args:
        path (Path): The TOML file in the sandbox config folder.

    Returns:
        bool: True when this is a per-app companion policy.

    """
    return (path.parent / f"{path.stem}{TRUSTED_MARKER_SUFFIX}").exists()


def _profile_entry(name: str, policy, *, builtin: bool) -> dict:
    """
    One row for a profile list, with values and the TOML representation.
    """
    module = policy_for_host()
    return {
        "name": name,
        "builtin": builtin,
        "values": dict(policy.__dict__),
        "toml": module.policy_to_toml(policy),
    }


def builtin_profiles() -> list[dict]:
    """
    The three shipped profiles — display only, never editable.
    """
    module = policy_for_host()
    return [
        _profile_entry(name, module.default_policy(name), builtin=True)
        for name in INTENTS
    ]


def custom_profiles(config_folder=None) -> list[dict]:
    """
    User-created profiles from the sandbox config folder.
    """
    module = policy_for_host()
    profiles: list[dict] = []
    folder = _folder(config_folder)
    if not folder.exists():
        return profiles
    for path in sorted(folder.glob("*.toml")):
        if path.stem in RESERVED_PROFILES:
            continue
        # Per-app companion policies live in the same folder but belong to
        # the Policies section, not the reusable Profiles section.
        if _is_app_policy(path):
            continue
        try:
            policy = module.load_policy(path)
        except Exception:
            continue
        profiles.append(_profile_entry(path.stem, policy, builtin=False))
    return profiles


def app_policies(config_folder=None) -> list[dict]:
    """
    Per-app companion policies from the sandbox config folder.

    Returns:
        list[dict]: One entry per ``.trusted``-marked TOML, keyed by the
        app/file stem that owns it.

    """
    module = policy_for_host()
    result: list[dict] = []
    folder = _folder(config_folder)
    if not folder.exists():
        return result
    for path in sorted(folder.glob("*.toml")):
        if path.stem in RESERVED_PROFILES or not _is_app_policy(path):
            continue
        try:
            policy = module.load_policy(path)
        except Exception:
            continue
        entry = _profile_entry(str(policy.name), policy, builtin=False)
        # 'key' is the app/file stem used to resolve this policy at run time;
        # 'name' is the friendly label (e.g. Firefox for firefox-esr).
        entry["key"] = path.stem
        result.append(entry)
    return result


def delete_app_policy(name: str, config_folder=None) -> bool:
    """
    Remove a per-app companion policy and its trusted marker.

    Args:
        name (str): The app/file stem the policy belongs to.

    Returns:
        bool: True when at least one of the TOML and marker files existed.

    """
    folder = _folder(config_folder)
    toml = folder / f"{name}.toml"
    marker = folder / f"{name}{TRUSTED_MARKER_SUFFIX}"
    found = False
    for path in (toml, marker):
        if path.is_file():
            path.unlink()
            found = True
    return found


def list_profiles(config_folder=None) -> list[dict]:
    """
    Built-in profiles first, then custom ones.
    """
    return builtin_profiles() + custom_profiles(config_folder)


def validate_profile_name(name: str) -> str:
    """
    Reject reserved names and anything that is not a plain file stem.
    """
    name = name.strip()
    if not name or name in RESERVED_PROFILES:
        raise ValueError("Profile name must not be empty or detonate/app/browser.")
    if not re.fullmatch(PROFILE_NAME_PATTERN, name):
        raise ValueError("Profile name may contain only letters, digits, - and _.")
    return name


def policy_by_name(name: str, config_folder=None):
    """
    Resolve a profile name to a validated platform Policy.

    Args:
        name (str): A built-in intent or a custom profile name.

    Returns:
        Policy: The platform policy object.

    Raises:
        ValueError: If a custom profile with this name does not exist.

    """
    module = policy_for_host()
    if name in RESERVED_PROFILES:
        return module.default_policy(name)
    validated = validate_profile_name(name)
    path = _folder(config_folder) / f"{validated}.toml"
    if not path.is_file():
        raise ValueError(f"No custom profile named {validated}.")
    return module.load_policy(path)


def build_profile(name: str, values: dict):
    """
    Construct a validated platform Policy from profile values.
    """
    module = policy_for_host()
    name = validate_profile_name(name)
    allowed = {f.name for f in fields(module.Policy)}
    clean = {key: value for key, value in values.items() if key in allowed}
    clean["name"] = name
    return module.Policy(**clean)


def save_profile(name: str, values: dict, config_folder=None) -> Path:
    """
    Persist a custom profile; built-in names are never writable.
    """
    module = policy_for_host()
    policy = build_profile(name, values)
    return module.save_policy(policy, name, _folder(config_folder))


def rename_profile(
    old_name: str, new_name: str, values: dict, config_folder=None
) -> Path:
    """
    Save a profile under a new name and remove the old file.

    Args:
        old_name (str): The current profile name.
        new_name (str): The name typed into the editor.
        values (dict): The edited policy fields.

    Returns:
        Path: The newly saved profile file.

    Raises:
        ValueError: If either name is reserved or invalid.

    """
    old = old_name if old_name in RESERVED_PROFILES else validate_profile_name(old_name)
    new = validate_profile_name(new_name)
    clean = dict(values)
    clean["name"] = new
    path = save_profile(new, clean, config_folder)
    if old != new:
        old_path = _folder(config_folder) / f"{old}.toml"
        if old_path.is_file():
            old_path.unlink()
    return path


def delete_profile(name: str, config_folder=None) -> bool:
    """
    Remove a custom profile file; built-ins cannot be deleted.
    """
    name = validate_profile_name(name)
    path = _folder(config_folder) / f"{name}.toml"
    if not path.is_file():
        return False
    path.unlink()
    return True
