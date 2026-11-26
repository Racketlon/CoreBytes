"""
CLI Display Module

Small presentation helpers that do not run any analysis: the welcome
banner, a general error panel and the sandbox policy summary shown before
a sample is executed.
"""

import os
from pathlib import Path

from rich.panel import Panel
from rich.text import Text

from corebytes.cli.context import console
from corebytes.sandbox.handler import policy_for_host

# The policy the panel shows is the one the sandbox of THIS host
# resolves: on Linux the bwrap/strace policy, on Windows the
# Sandboxie/Sysmon policy. Dispatched once at import, the same way the
# sandbox handler dispatches on the file's OS.
_platform = policy_for_host()
describe = _platform.describe
resolve_policy = _platform.resolve_policy


def welcome() -> None:
    """
    Print the CoreBytes welcome banner.
    """
    banner = Text(
        """
╔══════════════════════════════════════════╗
║              CoreBytes v1.0.0            ║
║       Interactive Malware Analysis       ║
╚══════════════════════════════════════════╝
""",
        style="bold cyan",
    )
    console.print(banner)
    console.print(
        "Analyses PE and ELF binaries for hidden shellcode via\n"
        "entropy scanning, YARA, multi-decoder pipeline, IoC\n"
        "extraction, and AI assessment.\n"
    )


def show_error(message: str) -> None:
    """
    Show a general error in a red panel.

    Args:
        message (str): The text to display.

    """
    console.print(
        Panel(
            Text(message, style="red"),
            title="Error",
            border_style="red",
        )
    )


def show_policy(path: Path, config_folder: Path | None = None, policy_obj=None) -> None:
    """
    Show which sandbox policy applies to a file before it runs.

    The policy is resolved the same way the sandbox resolves it: a
    companion TOML named after the file stem in the sandbox config folder
    wins, otherwise the detonate default applies.

    Args:
        path (Path): The file that is about to be executed.
        config_folder (Path | None): Folder with saved policies; defaults
            to the sandbox config folder of the current user.

    """
    try:
        data = (
            describe(policy_obj)
            if policy_obj is not None
            else describe(resolve_policy(path, config_folder))
        )
    except Exception:  # never block a run on a missing policy description
        return

    console.print(
        Panel(
            Text(
                "\n".join(
                    [
                        f"policy: {data['name']}",
                        f"intent: {data['intent']}",
                        f"network: {data['network']}",
                        f"readable: {data['fs_read']}",
                        *(
                            [
                                # The policy is a Linux abstraction; on
                                # Windows the Sandboxie box is what
                                # actually confines the run, so the
                                # panel names the real mechanism and
                                # hides rows the backend cannot honour.
                                "writable: none (box contents discarded)",
                                "home: Sandboxie box",
                                "trace: Sysmon event stream",
                                "seccomp: off (Windows uses the box)",
                                f"limits: {data['timeout']} s timeout",
                            ]
                            if os.name == "nt"
                            else [
                                f"writable: {data['fs_write']}",
                                f"home: {data['home']}",
                                f"gui: {data['gui']}",
                                f"audio: {data['audio']}",
                                f"dbus: {data['dbus']}",
                                f"dbus_talk: {data['dbus_talk']}",
                                f"seccomp: {data['seccomp']}",
                                f"trace: {data['trace']}",
                                f"user namespaces: {data['userns']}",
                                f"limits: {data['memory_mb']} MB, {data['pids_max']} processes, {data['timeout']} s",
                            ]
                        ),
                    ]
                )
            ),
            title="Sandbox policy for this file",
            border_style="magenta",
        )
    )
