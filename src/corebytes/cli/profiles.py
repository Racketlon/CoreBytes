"""
CLI commands for built-in and custom sandbox profiles.
"""

from pathlib import Path

from corebytes.cli.context import console
from corebytes.cli.policy_editor import configure_policy
from corebytes.sandbox.profiles import (
    app_policies,
    builtin_profiles,
    custom_profiles,
    delete_app_policy,
    delete_profile,
    save_profile,
    validate_profile_name,
)


def list_profiles() -> int:
    """
    Print the three shipped profiles and every custom profile.
    """
    for profile in builtin_profiles() + custom_profiles():
        title = "built-in" if profile["builtin"] else "custom"
        console.print(f"[bold]{profile['name']}[/] ({title})")
        console.print(profile["toml"])
    return 0


def list_policies() -> int:
    """
    Print every per-app companion policy with its TOML definition.
    """
    policies = app_policies()
    if not policies:
        console.print(
            "[dim]No per-app policies. Save one with 'corebytes --policy <file>'.[/]"
        )
        return 0
    for policy in policies:
        console.print(f"[bold]{policy['name']}[/] (app policy)")
        console.print(policy["toml"])
    return 0


def remove_policy(name: str) -> int:
    """
    Remove a per-app companion policy and its trusted marker.
    """
    if not name.strip():
        console.print("[red]Policy name must not be empty.[/]")
        return 1
    if delete_app_policy(name.strip()):
        console.print(f"[green]Deleted app policy {name.strip()!r}.[/]")
        return 0
    console.print(f"[yellow]No app policy named {name.strip()!r}.[/]")
    return 1


def remove_profile(name: str) -> int:
    """
    Remove a custom profile; built-in names are reserved.
    """
    try:
        validated = validate_profile_name(name)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        return 1
    if delete_profile(validated):
        console.print(f"[green]Deleted profile {validated!r}.[/]")
        return 0
    console.print(f"[yellow]No custom profile named {validated!r}.[/]")
    return 1


def edit_profile(name: str) -> int:
    """
    Create or edit a custom profile; shipped profile names are reserved.
    """
    try:
        validated = validate_profile_name(name)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        return 1

    folder = Path.home() / ".corebytes" / "sandbox"
    if not (folder / f"{validated}.toml").exists():
        base = builtin_profiles()[0]["values"]
        values = dict(base)
        values["name"] = validated
        try:
            save_profile(validated, values)
        except Exception as exc:
            console.print(f"[red]Could not create profile: {exc}[/]")
            return 1

    # A profile is a reusable template, not a per-app companion policy;
    # editing it must not write a .trusted marker.
    configure_policy(Path(validated), mark_trusted=False)
    return 0
