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
from corebytes.cli.check import check
from corebytes.cli.ps import ps
from corebytes.cli.stages import check_os

import json
import os
import signal
import time
from pathlib import Path
from corebytes.config.env import Env
from corebytes.config.configs import SANDBOX_INSTANCE_META_NAME
from corebytes.config.constants import APPS_DIR, WORKER_ENV
from corebytes.sandbox.background import (
    app_folder,
    cleanup_instances as backend_cleanup_instances,
    is_corebytes_worker,
    pid_alive,
    write_meta,
)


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
        # A name from the CLI must stay inside the instance registry: it
        # selects both the meta file we read and the PID we signal.
        folder = app_folder(target, APPS_DIR)
        if folder is None:
            console.print(f"[red]Invalid background instance name '{target}'.[/]")
            return 1
        meta_path = folder / SANDBOX_INSTANCE_META_NAME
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
        # The registry file is writable by the same user, so a planted
        # meta.json can name any live PID. Refuse to signal a process whose
        # /proc identity is readable and is not a CoreBytes worker.
        # GUI-detonated runs are tagged in the shared registry and are
        # stopped by the same helper; the CLI accepts those too.
        if not is_corebytes_worker(pid) and data.get("source") != "gui":
            console.print(
                f"[red]PID {pid} does not belong to a CoreBytes worker; "
                "refusing to kill it.[/]"
            )
            return 1
        try:
            os.kill(pid, signal.SIGTERM)
        except PermissionError:
            console.print(f"[red]Permission denied sending SIGTERM to {pid}.[/]")
            return 1
        # Give the worker a moment to write its final meta and tear down
        # the box. SIGKILL is the fallback for a stuck worker, not the
        # first signal: back-to-back kills leave no chance to clean up.
        for _ in range(10):
            if not pid_alive(pid):
                break
            time.sleep(0.05)
        if pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                console.print(f"[red]Permission denied sending SIGKILL to {pid}.[/]")
                return 1
            console.print(f"[green]Sent termination signals to process {pid}.[/]")
        else:
            console.print(f"[green]Stopped background process {pid}.[/]")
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
    # The GUI Cleanup button calls the same shared helper.
    removed, failed = backend_cleanup_instances()
    for name in removed:
        console.print(f"[green]Removed finished instance '{name}'.[/]")
    for name in failed:
        console.print(f"[red]Failed to remove {name}.[/]")
    return 1 if failed else 0


def setup_keys() -> int:
    """
    Walk the user through obtaining and storing CoreBytes API keys.

    Returns:
        int: 0 after keys are processed.

    """
    console.print("""
[bold]CoreBytes setup[/]

1. VirusTotal
   - Create an account:
     https://www.virustotal.com/gui/join-us
   - Find or create your API key:
     https://www.virustotal.com/gui/my-apikey

2. Hybrid Analysis
   - Create an account:
     https://www.hybrid-analysis.com/login
   - Open your account/profile and copy the API key:
     https://hybrid-analysis.com/profile#api-key

Leave a prompt empty to keep the existing value.
        """)
    vt = console.input("VirusTotal API key: ", password=True).strip()
    ha = console.input("Hybrid Analysis API key: ", password=True).strip()
    env = Env()
    if vt:
        env.set_env_key("VIRUSTOTAL_API_KEY", vt)
    if ha:
        env.set_env_key("HYBRID_ANALYSIS_API_KEY", ha)
    console.print(
        f"[green]Saved settings to {env.env_path}. "
        "Empty values leave the existing configuration unchanged.[/]"
    )
    return 0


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

    if os.environ.get(WORKER_ENV) == "1":
        from corebytes.sandbox.background import run_worker

        sys.exit(run_worker(sys.argv[1:]))

    args = parse_args()
    if getattr(args, "version", False):
        from corebytes.version import __version__

        console.print(f"CoreBytes {__version__}")
        sys.exit(0)
    if getattr(args, "engine_info", False):
        # Diagnostic only: report whether the bundled native engine loads and
        # passes its schema gate. It never changes analysis behaviour, so it is
        # printed and the process exits, like --version.
        from corebytes.analysis import rust_engine

        try:
            engine = rust_engine.load_engine()
            console.print(
                f"CoreBytes native engine: present "
                f"(version {engine.engine_version()}, "
                f"schema {engine.schema_version()})"
            )
        except rust_engine.RustEngineUnavailable as exc:
            console.print(
                "CoreBytes native engine: not available, using the "
                f"pure-Python path ({exc})"
            )
        sys.exit(0)
    if getattr(args, "profiles", False):
        from corebytes.cli.profiles import list_profiles

        sys.exit(list_profiles())
    if getattr(args, "policies", False):
        from corebytes.cli.profiles import list_policies

        sys.exit(list_policies())
    if getattr(args, "cached", False):
        from corebytes.cli.cache_list import list_cached

        sys.exit(list_cached())
    delete_profile = getattr(args, "delete_profile", None)
    if delete_profile is not None:
        from corebytes.cli.profiles import remove_profile

        sys.exit(remove_profile(delete_profile))
    delete_policy = getattr(args, "delete_policy", None)
    if delete_policy is not None:
        from corebytes.cli.profiles import remove_policy

        sys.exit(remove_policy(delete_policy))
    profile_name = getattr(args, "profile", None)
    if profile_name is not None:
        from corebytes.cli.profiles import edit_profile

        sys.exit(edit_profile(profile_name))
    # Handle top‑level management commands before any analysis.
    ps_val = getattr(args, "ps", False)
    if ps_val is not False:
        app = ps_val if isinstance(ps_val, str) else None
        sys.exit(ps(app))
    check_val = getattr(args, "check", False)
    if check_val is not False:
        app = check_val if isinstance(check_val, str) else None
        sys.exit(check(app))
    kill_val = getattr(args, "kill", None)
    if kill_val is not None:
        sys.exit(kill_instance(kill_val))
    if getattr(args, "cleanup", False):
        sys.exit(cleanup_instances())
    if getattr(args, "setup", False):
        sys.exit(setup_keys())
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

    # The OS check no longer aborts the run. A file the host cannot natively
    # execute (a document, or a binary built for the other OS) is still worth
    # analysing statically; it simply is not detonated here. check_os reports
    # the compatibility and returns whether host detonation is possible, and
    # the pipeline skips the sandbox stage when it is not. This keeps the CLI
    # in parity with the GUI, which already inspects any file type.
    can_detonate = check_os(path)

    if args.policy:
        configure_policy(path)
        return

    if args.show_policy:
        show_policy(path)
        return

    run_pipeline(args, path, can_detonate)


if __name__ == "__main__":
    main()
