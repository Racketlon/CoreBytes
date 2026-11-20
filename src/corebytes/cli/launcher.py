"""
CLI Launcher Module

Turns whatever the user typed into a real file and, when that file is a
launcher script, follows it to the program it actually starts. Ubuntu's
``/usr/bin/firefox`` is a shell script ending in an ``exec`` call, for
example; there is nothing useful to analyse until we reach the binary.
"""

import os
import re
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
    """
    Return True if the file starts with a shebang (``#!``).

    Args:
        path (Path): The file to check.

    Returns:
        bool: True if the content starts with a shell shebang, False
        otherwise.

    """
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return False


def _sub_vars(line: str, vars_state: dict[str, str]) -> str:
    """
    Substitute shell variables like $VAR or ${VAR} into a state map.

    Args:
        line (str): The shell code line to process.
        vars_state (dict[str, str]): A dictionary with existing mappings.

    Returns:
        str: The processed string with all variables replaced.

    """
    env_vars = {
        "HOME": str(Path.home()),
        "USER": os.environ.get("USER", ""),
        "XDG_RUNTIME_DIR": os.environ.get("XDG_RUNTIME_DIR", ""),
    }
    combined = {**env_vars, **vars_state}

    def replace_var(match):
        var_name = match.group(1) or match.group(2)
        return combined.get(var_name, match.group(0))

    return re.sub(r"\$\{(\w+)\}|\$(\w+)", replace_var, line)


def _script_exec_target(path: Path) -> Path | None:
    """
    Find the program a launcher script hands control to.

    Tracks simple variable assignments (VAR=VAL) and substitutes them in
    subsequent lines. It looks for an explicit ``exec `` call or the last
    valid executable identified in the script.

    Args:
        path (Path): The launcher script.

    Returns:
        Path | None: The target program, or None when none was found.

    """
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None

    vars_state: dict[str, str] = {}
    target: Path | None = None

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # 1. Minimal variable tracking: VAR=VALUE
        if "=" in line and not (line.startswith("if ") or line.startswith("while ")):
            parts = line.split("=", 1)
            key = parts[0].strip()
            if key.isidentifier():
                val = parts[1].strip().strip('"').strip("'")

                # Handle $(readlink ...) to statically evaluate variables
                if val.startswith("$(") and val.endswith(")"):
                    cmd_str = val[2:-1]
                    if "readlink" in cmd_str:
                        match = re.search(r'"([^"]+)"', cmd_str)
                        if match:
                            target_link = _sub_vars(match.group(1), vars_state)
                            if "$" not in target_link:
                                path_link = Path(target_link).expanduser()
                                try:
                                    val = str(path_link.resolve())
                                except Exception:
                                    pass
                else:
                    # Expand env/prev vars for normal assignments
                    val = _sub_vars(val, vars_state)

                # Handle $(dirname "$0") to statically evaluate directory variables
                if "$(dirname" in val:
                    try:
                        # compute parent dir of the script
                        parent_dir = str(path.parent)
                        # replace the whole $(dirname ...) block with parent_dir
                        val = re.sub(
                            r'\$\([^)]*dirname\s+"\$\0"\)[^)]*\)', parent_dir, val
                        )
                        val = re.sub(
                            r"\$\([^)]*dirname\s+\$\{?0\}?[^)]*\)", parent_dir, val
                        )
                        # if there are other things, try to just simplify if it's just the dirname block
                        if "$(dirname" in val or "$(" in val:
                            # fallback simple parse
                            val = parent_dir
                    except Exception:
                        pass

                vars_state[key] = _sub_vars(val, vars_state)
                continue

        # 2. Variable substitution
        line = _sub_vars(line, vars_state)

        # 3. Target identification
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            continue
        if not tokens:
            continue

        # Priority 1: Explicit 'exec'
        if tokens[0] == "exec" and len(tokens) >= 2:
            candidate = Path(tokens[1]).expanduser()
            if not candidate.is_absolute():
                local = path.parent / candidate
                which_path = shutil.which(tokens[1])
                candidate = Path(which_path) if which_path else local
            target = candidate
            continue

    if target is None and (
        path.read_text(errors="replace").startswith("#!")
        or path.suffix in (".sh", ".bash")
    ):
        return path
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
            if len(seen) == 1:
                return current if _is_launcher_script(real) else None
            return None
        seen.add(real)
        if not _is_launcher_script(real):
            return current
        target = _script_exec_target(real)
        if target is None or not target.exists():
            # Fallback: if we couldn't resolve deeper, return the current script itself
            # as the analysis target (e.g. steam.sh).
            if len(seen) > 1 and _is_launcher_script(real):
                return current
            return None
        if target.resolve() != real:
            console.print(
                f"[dim]{current.name} is a launcher script; following it to {target}[/]"
            )
        current = target
    return None
