"""
CLI Launcher Module

Turns whatever the user typed into a real file and, when that file is a
launcher script, follows it to the program it actually starts. Ubuntu's
``/usr/bin/firefox`` is a shell script ending in an ``exec`` call, for
example; there is nothing useful to analyse until we reach the binary.
"""

import os
import shlex
import shutil
from pathlib import Path

from rich.prompt import Prompt

from corebytes.cli.context import console


def locate_file(raw: str) -> Path:
    """
    Resolve a user argument to a real file.

    An existing path is used as is. A bare name with no directory part that
    is not in the current directory is looked up on PATH, so
    ``corebytes firefox`` works the same as ``corebytes /usr/bin/firefox``.

    Args:
        raw (str): The file argument (or interactive answer) as typed.

    Returns:
        Path: The best matching path; a non-existent path is returned
            unchanged so the caller can report it.
    """
    candidate = Path(os.path.expanduser(raw))
    if candidate.is_file():
        return candidate
    if os.sep not in raw:
        found = shutil.which(raw)
        if found and Path(found).is_file():
            return Path(found)
    return candidate


def get_file_path(args=None) -> Path:
    """
    Get the file to analyse from the CLI argument or an interactive prompt.

    Args:
        args: Parsed CLI arguments, or None for the interactive prompt.

    Returns:
        Path: The file to analyse.
    """
    if args is not None and args.file:
        return locate_file(args.file)
    return locate_file(Prompt.ask("[bold yellow]Enter the path to the file[/]"))


def _is_launcher_script(path: Path) -> bool:
    """Return True if the file starts with a shebang (``#!``)."""
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return False


def _exec_tokens(line: str) -> list[str] | None:
    """
    Parse a shell ``exec <program> ...`` line into its arguments.

    Returns None for any line that is not a simple, statically resolvable
    exec (for example ``exec "$@"`` or ``exec sh -c '...'``).
    """
    if not line.startswith("exec"):
        return None
    try:
        tokens = shlex.split(line, comments=True)
    except ValueError:
        return None
    if len(tokens) < 2 or tokens[0] != "exec" or "-c" in tokens[1:]:
        return None
    args = [t for t in tokens[1:] if not t.startswith(("-", "$")) and "=" not in t]
    return args or None


def _script_exec_target(path: Path) -> Path | None:
    """
    Find the program a launcher script hands control to.

    Looks for the last ``exec <program>`` call, the usual launcher shape:
    Ubuntu's ``/usr/bin/firefox`` ends in ``exec /snap/bin/firefox "$@"``.

    Args:
        path (Path): The launcher script.

    Returns:
        Path | None: The target program, or None when none was found.
    """
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None

    target: Path | None = None
    for line in text.splitlines():
        args = _exec_tokens(line.strip())
        if not args:
            continue
        candidate = Path(args[0])
        if not candidate.is_absolute():
            local = path.parent / candidate
            candidate = (
                local if local.exists() else Path(shutil.which(args[0]) or local)
            )
        target = candidate
    return target


def follow_launcher(path: Path, max_depth: int = 6) -> Path | None:
    """
    Resolve launcher scripts to the program they start.

    Args:
        path (Path): The file the user asked to analyse.
        max_depth (int): Maximum number of wrapper scripts to follow.

    Returns:
        Path | None: The path to analyse - the original file when it is a
            normal binary, or the program at the end of the exec chain.
            None when the file is a script whose target was not found.
    """
    current = path
    seen: set[Path] = set()
    for _ in range(max_depth):
        real = current.resolve()
        if real in seen:
            return None
        seen.add(real)
        if not _is_launcher_script(real):
            return current
        target = _script_exec_target(real)
        if target is None or not target.exists():
            return None
        if target.resolve() != real:
            console.print(
                f"[dim]{current.name} is a launcher script; following it to {target}[/]"
            )
        current = target
    return None
