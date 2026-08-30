"""
PoC CLI Main

Rich-based CLI to run, explain and self-test sandbox policies.
Mirrors the corebytes CLI conventions.

Usage:
    python -m PoC run /bin/ls --policy policies/detonate-offline.toml
    python -m PoC explain policies/browser.toml
    python -m PoC selftest
"""

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from PoC.config.configs import POLICY_DIR
from PoC.sandbox.engine import Engine, SandboxLaunchError
from PoC.sandbox.policy import Policy, PolicyError

console = Console()


def welcome() -> None:
    """Print the PoC banner."""
    console.print(
        Text(
            """
┌──────────────────────────────────────────┐
│   CoreBytes PoC — Policy Sandbox v0.1    │
│  declarative permissions + exploit       │
│  mitigations (GrapheneOS-style)          │
└──────────────────────────────────────────┘
""",
            style="bold magenta",
        )
    )


def load_policy(path: str | None) -> Policy:
    """Load policy from path or default detonation profile."""
    target = Path(path) if path else POLICY_DIR / "detonate-offline.toml"
    return Policy.load(target)


def cmd_run(args: argparse.Namespace) -> int:
    """Run a binary under a policy manifest."""
    try:
        policy = load_policy(args.policy)
    except (PolicyError, FileNotFoundError) as exc:
        console.print(f"[red]policy error:[/red] {exc}")
        return 2

    binary = args.binary
    argv = args.argv or []

    table = Table(title=f"Policy: {policy.name}", show_header=False, border_style="magenta")
    table.add_row("binary", f"{binary} {' '.join(argv)}")
    table.add_row("network", policy.network)
    table.add_row("fs_write", "\n".join(policy.fs_write) or "(none)")
    table.add_row("fs_read", "\n".join(policy.fs_read) or "(none)")
    table.add_row("seccomp", policy.seccomp)
    table.add_row("malloc", policy.malloc)
    table.add_row("timeout", f"{policy.timeout}s" if policy.timeout else "unlimited")
    console.print(table)

    engine = Engine()
    try:
        result = engine.run(policy, binary, argv)
    except SandboxLaunchError as exc:
        console.print(Panel(f"{exc}", title="SANDBOX LAUNCH FAILED", border_style="bright_red"))
        return 2

    if result.output.strip():
        console.print(result.output.rstrip(), markup=False, highlight=False)
        console.print()

    verdict = "[green]clean exit[/green]" if result.exit_code == 0 else "[red]non-zero exit[/red]"
    if result.killed_by_timeout:
        verdict = "[bright_red]KILLED BY TIMEOUT[/bright_red]"
    console.print(
        Panel(
            f"{verdict}\nbackend: {result.backend}   exit: {result.exit_code}   "
            f"duration: {result.duration_seconds}s",
            title="Result",
            border_style="magenta",
        )
    )
    return 0 if result.exit_code == 0 else 1


def cmd_explain(args: argparse.Namespace) -> int:
    """Explain a policy in human terms (GrapheneOS-style transparency)."""
    try:
        policy = load_policy(args.policy).expand_paths()
    except (PolicyError, FileNotFoundError) as exc:
        console.print(f"[red]policy error:[/red] {exc}")
        return 2

    lines = [
        f"This application [bold]{'' if policy.network == 'host' else 'CAN NOT '}use the network[/bold]",
        "It can [bold]read[/bold]: " + (", ".join(policy.fs_read) or "nothing extra"),
        "It can [bold]write[/bold]: " + (", ".join(policy.fs_write) or "nothing outside its private home"),
        "Syscalls are [bold]" + ("restricted (seccomp allowlist)[/bold]" if policy.seccomp == "strict" else "unrestricted[/bold]"),
        "Heap is [bold]" + ("hardened_malloc[/bold]" if policy.malloc == "hardened" else "system glibc malloc[/bold]"),
        "It gets killed after " + (f"[bold]{policy.timeout}s[/bold]" if policy.timeout else "never"),
    ]
    console.print(Panel("\n".join(lines), title=f"What '{policy.name}' may do", border_style="cyan"))
    return 0


def cmd_selftest(_args: argparse.Namespace) -> int:
    """Verify the sandbox actually enforces the policy."""
    from PoC.selftest import run_selftest

    return run_selftest(console)


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser."""
    parser = argparse.ArgumentParser(prog="PoC", description="CoreBytes sandbox PoC")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="execute a binary inside a policy sandbox")
    p_run.add_argument("binary")
    p_run.add_argument("--policy", default=None, help="TOML policy path (default: detonate-offline)")
    p_run.add_argument("argv", nargs=argparse.REMAINDER, help="arguments passed to the binary")

    p_exp = sub.add_parser("explain", help="show what a policy allows in plain language")
    p_exp.add_argument("policy", nargs="?", default=None)

    sub.add_parser("selftest", help="prove that isolation works")

    return parser


def main() -> int:
    """Entry point."""
    welcome()
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "run":
        return cmd_run(args)
    if args.command == "explain":
        return cmd_explain(args)
    if args.command == "selftest":
        return cmd_selftest(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
