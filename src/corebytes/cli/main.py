#!/usr/bin/env python3
"""
CoreBytes CLI Main

Interactive malware analysis CLI built with Rich. Prompts for a
file path (or accepts one as an argument) and runs the full pipeline:

  - OS compatibility check
  - VirusTotal OSINT lookup
  - Static analysis (PE/ELF → entropy → YARA → decoders → IoCs)
  - Dynamic analysis (Hybrid Analysis sandbox)
  - AI threat assessment via Ollama

Results are displayed in colour-coded panels and tables.
"""

import sys
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Prompt
from rich.status import Status
from rich.text import Text

from corebytes.ai.ai import AI
from corebytes.core.engine import Engine

console = Console()
ai = AI()
engine = Engine()
data = []


def welcome() -> None:
    """Print the CoreBytes welcome banner."""
    banner = Text(
        """
╔══════════════════════════════════════════╗
║              CoreBytes v1.0              ║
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


def get_file_path() -> Path:
    """
    Get the file path from CLI argument or interactive prompt.

    Returns:
        Path to the file to analyse.
    """
    if len(sys.argv) > 1:
        return Path(sys.argv[1])

    return Path(Prompt.ask("[bold yellow]Enter the path to the file[/]"))


def check_os(path: Path) -> bool:
    """
    Check host OS compatibility with the target file.

    Args:
        path (Path): Path to the file.

    Returns:
        True if compatible, False otherwise.
    """
    with Status("[bold blue]Checking OS compatibility...", spinner="dots"):
        result = engine.check_os_file_support(path)

    if result[0]:
        panel = Panel(
            Text(f"Host OS matches file target ({result[0]})", style="green"),
            title="OS Compatibility",
            border_style="green",
        )
        console.print(panel)
        return True

    panel = Panel(
        Text(result[1], style="red"),
        title="OS Compatibility",
        border_style="red",
    )
    console.print(panel)
    return False


def run_osint(path: Path) -> list:
    """
    Run VirusTotal OSINT lookup and display results.

    Args:
        path (Path): Path to the file.

    Returns:
        Raw OSINT result list.
    """
    with Status("[bold blue]Querying VirusTotal...", spinner="dots"):
        result = engine.osint(path, ai=True)

    panel = Panel(
        Markdown(f"**Verdict:** {result[0]}"),
        title="VirusTotal OSINT",
        border_style="yellow" if result[0] == "Clean" else "red",
    )
    console.print(panel)
    return result


def run_static_analysis(path: Path) -> list:
    """
    Run static malware analysis and display section results.

    Args:
        path (Path): Path to the file.

    Returns:
        Raw static analysis result.
    """
    with Status("[bold blue]Running static analysis...", spinner="dots"):
        result = engine.static_malware_analysis(path, ai=True)

    if isinstance(result, str):
        panel = Panel(
            Text(result, style="red"),
            title="Static Analysis",
            border_style="red",
        )
        console.print(panel)
    elif isinstance(result, list):
        console.print()
        for entry in result:
            if not isinstance(entry, list) or not entry:
                continue
            text = entry[0]
            # Skip the OS-detection entry (already shown by check_os).
            if text in ("Windows", "Linux", "MacOS", "Unknown"):
                if len(entry) > 1 and entry[1]:
                    console.print(
                        Panel(
                            Text(entry[1], style="italic"),
                            title=f"Detected OS: {text}",
                            border_style="blue",
                            title_align="left",
                        )
                    )
                continue
            lines = text.split("\n", 1)
            title = lines[0]
            body = lines[1] if len(lines) > 1 else ""
            panel = Panel(
                Text(body.strip()) if body.strip() else Text("(empty)"),
                title=Text(title),
                border_style="cyan",
                title_align="left",
            )
            console.print(panel)
        console.print()

    return result


def run_dynamic_analysis(path: Path) -> list | None:
    """
    Run dynamic analysis via Hybrid Analysis sandbox.

    Args:
        path (Path): Path to the file.

    Returns:
        Raw dynamic analysis result.
    """
    with Status("[bold blue]Submitting to Hybrid Analysis...", spinner="dots"):
        result = engine.dynamic_malware_analysis(path, ai=True)

    if result is None:
        threat = "Error: No result returned from Hybrid Analysis"
        style = "red"
    else:
        threat = result[0] if isinstance(result, list) else str(result)
        style = "yellow" if "Detect" in threat or "Score" in threat else "green"
        if "Failed" in threat or "No Internet" in threat:
            style = "yellow"
        if "Timeout" in threat:
            style = "red"

    panel = Panel(
        Markdown(threat),
        title="Dynamic Analysis (Hybrid Analysis)",
        border_style=style,
    )
    console.print(panel)
    return result


def run_sandbox(file_name: Path) -> int:
    """
    Run a sandboxed analysis of the given file.

    Args:
        file_name: Path to the file to analyze.

    Returns:
        Sandbox result code:
            0: Indicates successful completion of the subprocess.
            Positive Integer (N): Indicates the subprocess exited with status code N
            (e.g., 1 for general error, 127 for "command not found" in shell contexts).
            Negative Integer (-N): Indicates the process was terminated by signal N
            (e.g., -9 for SIGKILL, -15 for SIGTERM); this is POSIX-specific.
    """
    return engine.sandbox(file_name)


def run_ai_assessment() -> None:
    """Send collected data to Ollama and display the assessment."""
    with Status("[bold blue]Consulting AI...", spinner="dots"):
        response = ai.chat(data)

    markdown = Markdown(response["message"]["content"])
    panel = Panel(
        markdown,
        title="AI Threat Assessment",
        border_style="bold magenta",
    )
    console.print(panel)


def main() -> None:
    """
    Run the full interactive CoreBytes analysis pipeline.

    1. Welcome banner
    2. File selection (arg or interactive)
    3. OS compatibility check
    4. OSINT lookup
    5. Static analysis (PE/ELF → decoders → IoCs)
    6. Dynamic analysis (sandbox)
    7. AI assessment report (intercept)
    8. Sandbox program
    """
    welcome()
    path = get_file_path()

    if not path.exists():
        console.print(
            Panel(
                Text(f"File not found: {path}", style="red"),
                title="Error",
                border_style="red",
            )
        )
        sys.exit(1)

    if not check_os(path):
        sys.exit(1)

    # Stage 1: OSINT
    data.append(f"File name: {path}")
    osint_result = run_osint(path)
    data.append(f"OSINT (VirusTotal): {osint_result}")

    # Stop early if VirusTotal already classified it as malicious.
    if len(osint_result) > 1:
        run_ai_assessment()
        return

    # Stage 2: Static analysis
    static_result = run_static_analysis(path)
    data.append(f"Static Malware Analysis: {static_result}")

    # Stage 3: Dynamic analysis
    dynamic_result = run_dynamic_analysis(path)
    data.append(f"Dynamic Malware Analysis: {dynamic_result}")

    # Stage 4: AI assessment if anything was found
    if static_result or dynamic_result:
        run_ai_assessment()
    else:
        console.print("[green]No threats detected.[/]")

    # Stage 5: Sandbox program
    if str(
        Prompt.ask("[bold yellow]Do you want to run the sandbox (y/n)?[/]")
    ).lower() in ["yes", "y"]:
        sandbox_result = run_sandbox(path)
        console.print(f"Sandbox result: {sandbox_result}")
    else:
        console.print("[yellow]Skipping sandbox.[/]")


if __name__ == "__main__":
    main()
