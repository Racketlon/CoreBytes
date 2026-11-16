"""
CLI Sandbox PS Module

Background-instance overview: corebytes ps lists every app folder that
holds a meta.json - the registry entry a --background worker maintains -
and turns the lifecycle states into one Rich table. The foreground run
never writes meta (its output already reached the terminal), so ps shows
exactly the detached instances.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from rich.table import Table
from rich.text import Text

from corebytes.cli.context import console
from corebytes.config.configs import SANDBOX_INSTANCE_META_NAME
from corebytes.config.constants import APPS_DIR
from corebytes.sandbox.background import app_folder, exit_summary, pid_alive

STATUS_STYLES = {
    "starting": "yellow",
    "running": "bright_yellow",
    "completed": "green",
    "failed": "red",
    "stopped": "bright_red",
    "timedout": "bright_red",
    "lost": "bright_red",
}


def _load_meta(path: Path) -> dict | None:
    """
    Read one registry entry.

    Args:
        path (Path): Path of the meta.json.

    Returns:
        dict | None: The parsed meta, or None when it is unreadable (a
        worker that died between create and first write, or a broken
        file, must not take the whole ps down).
    """
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _refresh(status: str, pid: int | None) -> str:
    """
    Re-check a non-final state against the worker process.

    The worker writes its own final states; a "running" entry whose pid
    is gone means the worker died before its last update, and ps says
    "lost" instead of lying forever.

    Args:
        status (str): The state stored in meta.json.
        pid (int | None): The worker's process id.

    Returns:
        str: The state to display.
    """
    if status in ("starting", "running"):
        return status if pid_alive(pid) else "lost"
    return status


def _elapsed(meta: dict) -> str:
    """
    Render duration for the table.

    Args:
        meta (dict): One registry entry.

    Returns:
        str: Seconds for finished runs, a dashes placeholder otherwise.
    """
    duration = meta.get("duration")
    if duration is not None:
        return f"{duration:.1f}s"
    started = meta.get("started_at")
    if not started:
        return "-"
    try:
        seconds = max(
            0, (datetime.now(UTC) - datetime.fromisoformat(started)).total_seconds()
        )
    except ValueError:
        return "-"
    return f"{seconds:.0f}s (running)"


def ps(app: str | None = None) -> int:
    """
    List the sandbox's background instances and their states.

    Args:
        app (str | None): Restrict the table to one app folder name.

    Returns:
        int: 0 when at least one instance was listed, 1 otherwise.
    """
    entries: list[tuple[str, dict]] = []
    roots: list[Path] = []
    if app:
        folder = app_folder(app, APPS_DIR)
        if folder is None:
            console.print(f"[red]Invalid background instance name '{app}'.[/]")
            return 1
        roots.append(folder)
    else:
        roots.append(APPS_DIR)
    for root in roots:
        if not root.exists():
            continue
        candidates: list[Path] = (
            [root] if app else [folder for folder in root.iterdir() if folder.is_dir()]
        )
        for folder in candidates:
            meta = _load_meta(folder / SANDBOX_INSTANCE_META_NAME)
            if meta:
                entries.append((folder.name, meta))

    if not entries:
        console.print(
            "[yellow]No background sandbox instances found. "
            "Start one with corebytes --background <file>.[/]"
        )
        return 1

    entries.sort(key=lambda item: item[1].get("started_at", ""), reverse=True)
    table = Table(title="CoreBytes sandboxed instances", border_style="magenta")
    table.add_column("app")
    table.add_column("status")
    table.add_column("pid", justify="right")
    table.add_column("exit / stop reason", no_wrap=True)
    table.add_column("policy")
    table.add_column("started")
    table.add_column("duration", justify="right")
    for name, meta in entries:
        status = _refresh(str(meta.get("status", "lost")), meta.get("pid"))
        exit_text = "..."
        reason = meta.get("reason")
        exit_code = meta.get("exit_code")
        if reason:
            # The monitor's verdict, or the signal text exit_summary built.
            exit_text = str(reason)
        elif exit_code is not None:
            exit_text = exit_summary(exit_code) or str(exit_code)
        elif status == "timedout":
            exit_text = "killed by policy timeout"
        table.add_row(
            name,
            Text(status, style=STATUS_STYLES.get(status, "default")),
            str(meta.get("pid") or "-"),
            exit_text,
            str(meta.get("policy") or "-"),
            str(meta.get("started_at") or "-"),
            _elapsed(meta),
        )
    console.print(table)
    console.print(
        r"[dim]live evidence: corebytes --check \[app] - or tail -f background.log in the instance's app folder[/]"
    )
    return 0
