"""
CLI Sandbox Check Module

corebytes --check <app> reads the evidence one --background instance
keeps in its app folder (meta.json state + background.log stream) and
renders one report: the lifecycle status, why the run ended and the last
syscall lines. The alternative was the manual dance the ps footer used
to suggest - tail -f the log in the instance's app folder - which this
command replaces.
"""

import os
from datetime import datetime
from pathlib import Path

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from corebytes.cli.context import console
from corebytes.cli.ps import STATUS_STYLES, _load_meta, _refresh
from corebytes.config.configs import (
    SANDBOX_INSTANCE_META_NAME,
    REPORT_TAIL_LINES,
)
from corebytes.config.constants import (
    APPS_DIR,
    LARGE_LOG_BYTES,
)
from corebytes.sandbox.background import app_folder, exit_summary


def _tail_lines(path: Path, count: int = REPORT_TAIL_LINES) -> list[str]:
    """
    Read the last lines of an evidence log without loading it whole.

    A long-lived instance (trace on, server up for minutes) can keep a
    strace stream that is far too big for a plain read_text(); the
    report therefore walks backwards from the file end in small chunks
    and stops as soon as enough newlines have been gathered.

    Args:
        path (Path): The log file to tail.
        count (int): The maximum number of lines to return.

    Returns:
        list[str]: The up-to-``count`` final lines, decoded with
        replacement characters so a torn multi-byte write cannot crash
        the report; an empty list when the file is missing or empty.

    """
    if not path.is_file():
        return []
    collected = b""
    position = 0
    with path.open("rb") as handle:
        size = handle.seek(0, os.SEEK_END)
        position = size
        # One extra newline guards against the file's trailing newline
        # stealing a wanted line from the tail.
        wanted = count + 1
        while position > 0 and collected.count(b"\n") < wanted:
            step = min(4096, position)
            position -= step
            handle.seek(position)
            collected = handle.read(step) + collected
    lines = [line.decode("utf-8", errors="replace") for line in collected.split(b"\n")]
    if lines and lines[-1] == "":
        lines.pop()
    if position > 0 and lines:
        # Reading stopped mid-file, so the first fragment observed here
        # starts inside a line it has no start for: a partial line is
        # dropped rather than displayed torn.
        lines.pop(0)
    return lines[-count:]


def _count_trace_events(path: Path) -> str:
    """
    Summarise how many syscall events the log holds.

    Args:
        path (Path): The log file to summarise.

    Returns:
        str: A compact human text - a plain count, "many (log >32 MB)"
        for oversized logs the report refuses to scan, or "none" when
        the log holds no strace stream (e.g. a launch failure).

    """
    if not path.is_file():
        return "none"
    if path.stat().st_size > LARGE_LOG_BYTES:
        return f"many (log over {LARGE_LOG_BYTES // (1024*1024)} MB)"
    # The trace prefix follows the platform (sysmon on Windows,
    # strace elsewhere); a log written on either OS counts.
    events = sum(
        1 for line in path.open("rb") if line.startswith((b"[strace] ", b"[sysmon] "))
    )
    return str(events)


def _stop_reason(meta: dict) -> str:
    """
    Build the exit / stop reason line the report shows for one instance.

    Args:
        meta (dict): The instance registry entry.

    Returns:
        str: The monitor's verdict, the signal summary for a crash, or
        a dashes placeholder while the run is still going.

    """
    reason = meta.get("reason")
    if reason:
        return str(reason)
    exit_code = meta.get("exit_code")
    if exit_code is not None:
        return exit_summary(exit_code) or str(exit_code)
    return "-"


def _pick_instance(name: str | None) -> tuple[Path | None, dict | None]:
    """
    Resolve the instance the report should describe.

    Without a name the most recently started instance wins, because the
    just-launched run is the one the caller wants to check. Names that
    match no app folder yield nothing and print their error.

    Args:
        name (str | None): The app folder name, or None for "the latest".

    Returns:
        tuple[Path | None, dict | None]: The instance's app folder and
        its loaded registry entry, or (None, None) when no instance
        matches.

    """
    if name:
        folder = app_folder(name, APPS_DIR)
        if folder is None:
            console.print(f"[red]Invalid background instance name '{name}'.[/]")
            return None, None
        meta = _load_meta(folder / SANDBOX_INSTANCE_META_NAME)
        if meta is None:
            console.print(f"[red]No such background instance '{name}'.[/]")
            return None, None
        return folder, meta

    best: tuple[Path | None, dict | None] = (None, None)
    if not APPS_DIR.exists():
        return best
    for folder in APPS_DIR.iterdir():
        if not folder.is_dir():
            continue
        meta = _load_meta(folder / SANDBOX_INSTANCE_META_NAME)
        if meta is None:
            continue
        if best[1] is None or str(meta.get("started_at", "")) > str(
            best[1].get("started_at", "")
        ):
            best = (folder, meta)
    return best


def _last_update(path: Path) -> str:
    """
    Describe how long ago the instance last wrote its evidence log.

    Args:
        path (Path): The log file whose modification time applies.

    Returns:
        str: A seconds- or minutes-scale age, or "-" for a missing log.

    """
    if not path.is_file():
        return "-"
    seconds = max(
        0,
        (datetime.now() - datetime.fromtimestamp(path.stat().st_mtime)).total_seconds(),
    )
    if seconds < 60:
        return f"{seconds:.0f}s ago"
    return f"{seconds / 60:.0f} min ago"


def check(app: str | None = None) -> int:
    """
    Report the state and the log tail of one background instance.

    Args:
        app (str | None): The instance's app folder name; None checks
            the most recently started instance.

    Returns:
        int: 0 when a report was rendered, 1 when no instance (or no
        meta entry) matched.

    """
    folder, meta = _pick_instance(app)
    if folder is None or meta is None:
        console.print(
            "[yellow]No background sandbox instances found. "
            "Start one with corebytes --background <file>.[/]"
        )
        return 1

    name = folder.name
    status = _refresh(str(meta.get("status", "lost")), meta.get("pid"))
    log = Path(meta.get("log") or folder / "background.log")

    table = Table(title=f"Evidence check: {name}", border_style="magenta")
    table.add_column("field")
    table.add_column("value", no_wrap=False)
    table.add_row(
        "status",
        Text(status, style=STATUS_STYLES.get(status, "default")),
    )
    table.add_row("pid", str(meta.get("pid") or "-"))
    table.add_row("file", str(meta.get("file") or name))
    table.add_row("policy", str(meta.get("policy") or "-"))
    argv = meta.get("argv") or []
    table.add_row("argv", " ".join(str(a) for a in argv) or "(none)")
    table.add_row("started", str(meta.get("started_at") or "-"))
    table.add_row("stop / exit", _stop_reason(meta))
    console.print(table)

    console.print(
        Panel(
            Text("\n".join(_tail_lines(log)) or "(log is empty so far)"),
            title=f"last {REPORT_TAIL_LINES} evidence lines",
            subtitle=str(log),
            border_style="magenta",
        )
    )
    console.print(
        f"syscall events: {_count_trace_events(log)} | last log write: {_last_update(log)}"
    )
    hint = (
        f"rerun corebytes --check {name} to refresh the report"
        if status not in ("completed", "failed", "stopped", "timedout")
        else f"inspect the full log: less {log}"
    )
    console.print(f"[dim]tip: {hint}[/]")
    return 0
