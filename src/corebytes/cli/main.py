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
from corebytes.cli.stages import check_os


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
    """
    args = parse_args()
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
