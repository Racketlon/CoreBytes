#!/usr/bin/env python3
"""
CoreBytes CLI Main

Interactive malware analysis CLI built with Rich. Prompts for a
file path (or accepts one as an argument) and runs the full pipeline:

  - OS compatibility check
  - VirusTotal OSINT lookup (early stop on a reputation hit)
  - Static analysis (PE/ELF → entropy → YARA → decoders → IoCs)
  - Dynamic analysis (Hybrid Analysis sandbox)
  - AI overview of the scanner findings
  - The user decides, then the sandbox detonates the file
  - A monitored run: malicious output stops the kill, the AI explains
    why, and the file is flagged as malicious in the cache

A file that was already analysed is not scanned again: the run is keyed on
the SHA-256 of its bytes, so identical content yields the stored verdict.
A cached file that was not blocked runs without asking again; a blocked
file is never executed. --no-cache forces a fresh analysis.

This module is intentionally thin: it parses the arguments, applies the
human gate, resolves the file and then hands over to the pipeline, or to
the sandbox policy editor for --policy <file>. The stages themselves
live in corebytes.cli.stages and the verdict rules in corebytes.cli.verdict.
"""

import sys

from rich.panel import Panel
from rich.text import Text

from corebytes.cli.access import human_gate
from corebytes.cli.arguments import parse_args
from corebytes.cli.context import console
from corebytes.cli.display import show_error, show_policy, welcome
from corebytes.cli.launcher import follow_launcher, get_file_path
from corebytes.cli.pipeline import run_pipeline
from corebytes.cli.policy_editor import configure_policy
from corebytes.cli.ps import ps
from corebytes.cli.stages import check_os

import json
import os
import signal
import shutil
from pathlib import Path
from corebytes.config.constants import APPS_DIR, TERMINAL_STATUSES
from corebytes.config.configs import SANDBOX_INSTANCE_META_NAME
from corebytes.sandbox.background import write_meta, pid_alive


def kill_instance(target: str) -> int:
    """
    Kill a background instance identified by app folder name or PID.

    Args:
        target (str): App folder name or process id of the instance to
            kill.

    Returns:
        int: 0 when the instance is successfully terminated or marked as
        stopped, 1 on error.
    """
    pid: int | None = None
    meta_path: Path | None = None
    if target.isdigit():
        pid = int(target)
        for app_dir in APPS_DIR.iterdir():
            cand = app_dir / SANDBOX_INSTANCE_META_NAME
            if not cand.is_file():
                continue
            try:
                data = json.loads(cand.read_text())
            except Exception:
                continue
            if data.get("pid") == pid:
                meta_path = cand
                break
        if meta_path is None:
            console.print(f"[red]No background instance with PID {pid} found.[/]")
            return 1
    else:
        meta_path = APPS_DIR / target / SANDBOX_INSTANCE_META_NAME
        if not meta_path.is_file():
            console.print(f"[red]No such background instance '{target}'.[/]")
            return 1
        try:
            data = json.loads(meta_path.read_text())
        except Exception:
            console.print(f"[red]Failed to read meta for '{target}'.[/]")
            return 1
        pid = data.get("pid")
        if not pid:
            console.print(f"[red]Instance '{target}' has no recorded PID.[/]")
            return 1
    if pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except PermissionError:
            console.print(f"[red]Permission denied sending SIGTERM to {pid}.[/]")
            return 1
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            console.print(f"[red]Permission denied sending SIGKILL to {pid}.[/]")
            return 1
        console.print(f"[green]Sent termination signals to process {pid}.[/]")
    else:
        console.print(f"[yellow]Process {pid} is not alive; marking as stopped.[/]")
    # Update meta
    try:
        meta = json.loads(meta_path.read_text())
    except Exception:
        meta = {}
    meta.update({"status": "stopped", "reason": "killed by user", "pid": pid})
    write_meta(meta_path, meta)
    return 0


def cleanup_instances() -> int:
    """
    Remove folders of finished background instances.

    Returns:
        int: 0 when cleanup succeeded, 1 if a folder could not be
        removed.
    """
    terminal = TERMINAL_STATUSES
    errors = False
    for app_dir in APPS_DIR.iterdir():
        meta_file = app_dir / SANDBOX_INSTANCE_META_NAME
        if not meta_file.is_file():
            continue
        try:
            meta = json.loads(meta_file.read_text())
        except Exception:
            continue
        if meta.get("status") in terminal:
            try:
                shutil.rmtree(app_dir)
                console.print(f"[green]Removed finished instance '{app_dir.name}'.[/]")
            except Exception as e:
                console.print(f"[red]Failed to remove {app_dir}: {e}[/]")
                errors = True
    return 1 if errors else 0


def main() -> None:
    """
    Run the full interactive CoreBytes analysis pipeline.

    0. Human verification gate (only when --no-vt / --no-ha is used)
    1. Welcome banner
    2. File selection (arg or interactive)
    3. OS compatibility check
    4. Hand over to the pipeline (cache, OSINT, static, dynamic, sandbox,
       AI assessment), to the policy editor when --policy is given, or
       only print the policy when --show-policy is given.

    `corebytes ps` is a short-circuit command: it skips the analysis
    pipeline entirely and prints the background instance overview.
    """

    args = parse_args()
    # Handle top‑level management commands before any analysis.
    ps_val = getattr(args, "ps", False)
    if ps_val is not False:
        app = ps_val if isinstance(ps_val, str) else None
        sys.exit(ps(app))
    kill_val = getattr(args, "kill", None)
    if kill_val is not None:
        sys.exit(kill_instance(kill_val))
    if getattr(args, "cleanup", False):
        sys.exit(cleanup_instances())
    if args.no_vt or args.no_ha:
        human_gate()

    welcome()
    path = get_file_path(args)

    if not path.is_file():
        message = (
            f"Not a regular file: {path}"
            if path.exists()
            else f"File not found: {path}"
        )
        show_error(message)
        sys.exit(1)

    # A launcher script (e.g. Ubuntu's /usr/bin/firefox) is not a binary we
    # can analyse; follow it to the program it starts and analyse that.
    resolved = follow_launcher(path)
    if resolved is None:
        console.print(
            Panel(
                Text(
                    f"{path} is a launcher script and the program it starts "
                    "was not found, so there is nothing to analyse.",
                    style="yellow",
                ),
                title="Launcher script",
                border_style="yellow",
            )
        )
        sys.exit(1)
    path = resolved

    if not check_os(path):
        sys.exit(1)

    if args.policy:
        configure_policy(path)
        return

    if args.show_policy:
        show_policy(path)
        return

    run_pipeline(args, path)


if __name__ == "__main__":
    main()
