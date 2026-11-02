"""
CLI Policy Editor Module

Interactive editor for the sandbox policy TOML files. Every answer is
read as text, validated against the allowed values and collected into a
Policy; the dataclass validation and save_policy (which loads the file
back and compares it) refuse to store a policy the sandbox cannot use.

Hand editing a .toml can crash the run with an invalid file; this editor
never saves a broken one. The command is:

    corebytes --policy <file>
"""

from pathlib import Path

from rich.prompt import IntPrompt, Prompt

from corebytes.cli.context import console
from corebytes.cli.display import show_policy
from corebytes.sandbox.linux.policy import (
    HOME_MODES,
    INTENTS,
    NETWORK_MODES,
    SECCOMP_MODES,
    Policy,
    PolicyError,
    resolve_policy,
    save_policy,
)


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
    answer = str(Prompt.ask(f"[cyan]{label}[/]", default=default))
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


def configure_policy(file_path: Path, config_folder: Path | None = None) -> None:
    """
    Edit (or create) the sandbox policy file for one file.

    The answers start from the resolved policy of the file, so the
    existing companion TOML or the detonate default is pre-filled and
    the user only changes what the tool really needs. The result is
    validated and saved to <config_folder>/<file stem>.toml.

    Args:
        file_path (Path): The file the policy belongs to (the file stem
            decides the policy file name).
        config_folder (Path | None): Folder to save into; defaults to
            the sandbox config folder of the current user.
    """
    file_path = Path(file_path)
    current = resolve_policy(file_path, config_folder)

    console.print(
        f"[bold]Configuring the sandbox policy for[/] {file_path.name}\n"
        "[dim]Press Enter to keep the value in [brackets].[/]"
    )
    console.print(
        "[dim]~ paths work; a path that is not listed does not exist "
        "inside the sandbox.[/]\n"
    )

    fields = {
        "name": _ask_name(current.name),
        "intent": Prompt.ask(
            "[cyan]intent[/]", choices=INTENTS, default=current.intent
        ),
        "network": Prompt.ask(
            "[cyan]network[/]", choices=NETWORK_MODES, default=current.network
        ),
        "fs_read": _ask_text_list("fs_read (read-only allow list)", current.fs_read),
        "fs_write": _ask_text_list("fs_write (writable allow list)", current.fs_write),
        "home_mode": Prompt.ask(
            "[cyan]home_mode[/]", choices=HOME_MODES, default=current.home_mode
        ),
    }
    for label, key in (
        ("gui", "gui"),
        ("audio", "audio"),
        ("dbus", "dbus"),
        ("trace", "trace"),
    ):
        on = Prompt.ask(
            f"[cyan]{label}[/] (y/n)"
            + (
                " - enabling this intercepts every syscall and heavily slows the program"
                if label == "trace"
                else ""
            ),
            default="y" if getattr(current, key) else "n",
        )
        fields[key] = on.lower() in ("y", "yes")
    if fields["dbus"]:
        fields["dbus_talk"] = _ask_text_list(
            "dbus_talk (allowed bus names)", current.dbus_talk
        )
    else:
        fields["dbus_talk"] = []
    fields["seccomp"] = Prompt.ask(
        "[cyan]seccomp[/]", choices=SECCOMP_MODES, default=current.seccomp
    )
    fields["no_new_userns"] = Prompt.ask(
        "[cyan]no_new_userns[/] (y/n, disabled userns = no sandbox escape)",
        default="y" if current.no_new_userns else "n",
    ).lower() in ("y", "yes")
    fields["memory_mb"] = _ask_int("memory_mb (0 = unlimited)", current.memory_mb)
    fields["pids_max"] = _ask_int("pids_max (0 = unlimited)", current.pids_max)
    fields["cpu_percent"] = _ask_int("cpu_percent (0 = unlimited)", current.cpu_percent)
    fields["timeout"] = _ask_int("timeout seconds (0 = none)", current.timeout)

    try:
        policy = Policy(**fields)
    except PolicyError as error:
        console.print(f"[red]Invalid policy, nothing was saved:[/] {error}")
        return

    try:
        path = save_policy(policy, file_path.stem, config_folder)
    except (OSError, PolicyError) as error:
        console.print(f"[red]The policy could not be saved:[/] {error}")
        return

    console.print(f"\n[green]Policy saved:[/] {path}")
    console.print("[green]CoreBytes validated the file; this policy now applies:[/]")
    show_policy(file_path, config_folder)
