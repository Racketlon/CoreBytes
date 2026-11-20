"""
CLI Policy Editor Module

Interactive editor for the sandbox policy TOML files. Every answer is
read as text, validated against the allowed values and collected into
the host platform's Policy; the dataclass validation and save_policy
(which loads the file back and compares it) refuse to store a policy
the sandbox cannot use.

The editor is platform aware: it asks only about fields the platform's
sandbox actually enforces. On Windows that is the shared skeleton
(name, intent, network, home_mode, trace, timeout) - asking about dbus
or seccomp there would write keys the Windows loader then refuses with
"unknown keys", which crashed the next run. On Linux the full field set
is asked.

Hand editing a .toml can crash the run with an invalid file; this editor
never saves a broken one and is also the recovery path: when the
existing companion file is invalid (foreign keys, bad values), the
editor starts from the detonate default and saving replaces the broken
file. The command is:

    corebytes --policy <file>
"""

import os
from pathlib import Path

from rich.prompt import IntPrompt, Prompt

from corebytes.cli.context import console
from corebytes.cli.display import show_policy
from corebytes.sandbox.policy import HOME_MODES, PolicyError

# The host platform's policy module decides its own network vocabulary,
# defaults and fields; the intents and home modes both platforms share
# come from the shared core. A lazy platform choice keeps the editor
# honest - it can never write a key the platform's loader does not know.
if os.name == "nt":
    from corebytes.sandbox.windows import policy as platform_policy
else:
    from corebytes.sandbox.linux import policy as platform_policy


def _ask_name(current: str) -> str:
    """
    Ask for the policy name.

    The name becomes part of the policy metadata only, the saved file is
    named after the sample stem, so a "/" would never be a filename, but
    it still must not contain one.

    Args:
        current (str): The name of the policy the edit starts from.

    Returns:
        str: A name without path separators.

    """
    while True:
        answer = Prompt.ask("[cyan]Policy name[/]", default=current).strip()
        if answer and "/" not in answer and "\\" not in answer:
            return answer
        console.print("[red]The name must be non-empty and path-free.[/]")


def _ask_text_list(label: str, current: list[str]) -> list[str]:
    """
    Ask for a comma-separated list of paths, keeping ~ shortcuts.

    Args:
        label (str): The field name shown to the user.
        current (list[str]): The values the field starts with.

    Returns:
        list[str]: The cleaned list (one path per entry, no empty parts).

    """
    default = ", ".join(current)
    answer = str(Prompt.ask(f"[cyan]{label}[/]", default=default)).strip()
    # "none" is how the editor expresses an empty allow-list; without this
    # it becomes a literal path entry ["none"].
    if answer.lower() == "none":
        return []
    return [part.strip() for part in answer.split(",") if part.strip()]


def _ask_int(label: str, current: int) -> int:
    """
    Ask for a whole number, 0 meaning unlimited for the caps fields.

    Args:
        label (str): The field name shown to the user.
        current (int): The value the field starts with.

    Returns:
        int: The parsed value.

    """
    return int(IntPrompt.ask(f"[cyan]{label}[/]", default=current))


def _ask_switch(key: str, current: bool, note: str = "") -> bool:
    """
    Ask a yes/no question for one boolean policy field.

    Args:
        key (str): The field name shown to the user.
        current (bool): The value the field starts with.
        note (str): Extra explanation appended to the prompt line.

    Returns:
        bool: The parsed switch.

    """
    on = Prompt.ask(
        f"[cyan]{key}[/] (y/n){note}",
        default="y" if current else "n",
    )
    return on.lower() in ("y", "yes")


def configure_policy(
    file_path: Path, config_folder: Path | None = None, *, mark_trusted: bool = True
) -> None:
    """
    Edit (or create) the sandbox policy file for one file.

    The answers start from the resolved policy of the file, so the
    existing companion TOML or the detonate default is pre-filled and
    the user only changes what the tool really needs. When the existing
    companion file is invalid, the editor starts from the detonate
    default instead - saving then replaces the broken file, so
    ``--policy`` is also the recovery path for a hand-edited policy.
    The result is validated and saved to <config_folder>/<file stem>.toml.

    Args:
        file_path (Path): The file the policy belongs to (the file stem
            decides the policy file name).
        config_folder (Path | None): Folder to save into; defaults to
            the sandbox config folder of the current user.
        mark_trusted (bool): Write a .trusted marker so this file's policy
            is honoured. True for companion app policies (--policy), False
            when editing a reusable profile (--profile).

    """
    file_path = Path(file_path)
    try:
        current = platform_policy.resolve_policy(file_path, config_folder)
    except PolicyError as error:
        console.print(f"[red]The existing policy is invalid:[/] {error}")
        console.print(
            "[yellow]The editor starts from the detonate default; "
            "saving replaces the broken file.[/]"
        )
        current = platform_policy.detonate_policy(file_path)

    console.print(
        f"[bold]Configuring the sandbox policy for[/] {file_path.name!r}\n"
        "[dim]Press Enter to keep the value in [brackets].[/]"
    )
    console.print(
        "[dim]~ paths work; a path that is not listed does not exist "
        "inside the sandbox.[/]\n"
    )

    fields: dict[str, object] = {
        "name": _ask_name(current.name),
        "intent": Prompt.ask(
            "[cyan]intent[/]", choices=platform_policy.INTENTS, default=current.intent
        ),
        "network": Prompt.ask(
            "[cyan]network[/]",
            choices=platform_policy.NETWORK_MODES,
            default=current.network,
        ),
        "home_mode": Prompt.ask(
            "[cyan]home_mode[/]",
            choices=HOME_MODES,
            default=current.home_mode,
        ),
    }

    # Path grants exist only where the backend mounts paths (Linux);
    # on Windows the box view covers the host file system and there is
    # nothing to ask.
    for key, label in (
        ("fs_read", "fs_read (read-only allow list)"),
        ("fs_write", "fs_write (writable allow list)"),
    ):
        if hasattr(current, key):
            fields[key] = _ask_text_list(label, getattr(current, key))

    # The boolean switches, asked only when the platform policy carries
    # the field, in the order the policy panel shows them.
    for key, note in (
        ("gui", ""),
        ("audio", ""),
        ("dbus", ""),
        (
            "trace",
            " - enabling this intercepts every syscall and heavily slows the program",
        ),
    ):
        if hasattr(current, key):
            fields[key] = _ask_switch(key, getattr(current, key), note)
    if fields.get("dbus"):
        fields["dbus_talk"] = _ask_text_list(
            "dbus_talk (allowed bus names)", current.dbus_talk
        )
    elif hasattr(current, "dbus_talk"):
        fields["dbus_talk"] = []
    if hasattr(current, "seccomp"):
        fields["seccomp"] = Prompt.ask(
            "[cyan]seccomp[/]",
            choices=platform_policy.SECCOMP_MODES,
            default=current.seccomp,
        )
    if hasattr(current, "no_new_userns"):
        fields["no_new_userns"] = _ask_switch(
            "no_new_userns",
            current.no_new_userns,
            " (disabled userns = no sandbox escape)",
        )

    for key, label in (
        ("memory_mb", "memory_mb (0 = unlimited)"),
        ("pids_max", "pids_max (0 = unlimited)"),
        ("cpu_percent", "cpu_percent (0 = unlimited)"),
        ("timeout", "timeout seconds (0 = none)"),
    ):
        if hasattr(current, key):
            fields[key] = _ask_int(label, getattr(current, key))

    try:
        policy = platform_policy.Policy(**fields)
    except PolicyError as error:
        console.print(f"[red]Invalid policy, nothing was saved:[/] {error}")
        return

    try:
        path = platform_policy.save_policy(policy, file_path.stem, config_folder)
    except (OSError, PolicyError) as error:
        console.print(f"[red]The policy could not be saved:[/] {error}")
        return

    if mark_trusted:
        # Saving a companion policy is the explicit human decision to trust
        # this program: mark it so resolve_policy honours the values instead
        # of falling back to the hard detonate defaults. A reusable profile
        # (--profile) must NOT be marked, or it would show up as a per-app
        # policy in --policies and the GUI Policies tab.
        from corebytes.sandbox.policy import mark_policy_trusted

        mark_policy_trusted(file_path, config_folder)
    console.print(f"\n[green]Policy saved:[/] {path}")
    if mark_trusted:
        console.print(
            "[green]CoreBytes validated the file; this policy now applies:[/]"
        )
        show_policy(file_path, config_folder, policy_obj=policy)
