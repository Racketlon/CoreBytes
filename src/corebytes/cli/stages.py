"""
CLI Stages Module

The individual analysis stages: OS check, VirusTotal OSINT, static
analysis, Hybrid Analysis, sandbox detonation and the final AI
assessment. Each stage runs one part of the engine and shows its result;
none of them decides the order, which is the pipeline's job.
"""

from datetime import UTC, datetime
from pathlib import Path

from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Prompt
from rich.status import Status
from rich.text import Text

from corebytes.ai.ai import short_verdict
from corebytes.cli.context import ai, collected_data, console, engine
from corebytes.cli.display import show_policy
from corebytes.cli.verdict import (
    OS_ENTRY_TITLES,
    apply_required_verdict,
    display_static_finding,
    osint_statement,
)
from corebytes.sandbox.linux.filesystem import sandbox_home
from corebytes.sandbox.linux.policy import describe, resolve_policy


def check_os(path: Path) -> bool:
    """
    Check host OS compatibility with the target file and show the result.

    Args:
        path (Path): The file to analyse.

    Returns:
        bool: True when the host can run the file, False otherwise.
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
    Run the VirusTotal OSINT lookup and show the result.

    Args:
        path (Path): The file to analyse.

    Returns:
        list: The raw OSINT result.
    """
    with Status("[bold blue]Querying VirusTotal...", spinner="dots"):
        result = engine.osint(path, ai=True)

    # The ai=True result carries the stats dict first; the fact sentence
    # doubles as the verdict here so the count panel and the verdict
    # panel are one panel, not the same text shown twice.
    if len(result) >= 4 and isinstance(result[0], dict):
        counts = {}
        for key, value in result[0].items():
            try:
                counts[key] = int(value)
            except TypeError, ValueError:
                pass
        flagged = counts.get("malicious", 0) + counts.get("suspicious", 0)
        total = sum(counts.values())
        statement = osint_statement(result)
        if statement:
            content = f"**{statement}**\n\n*I suggest not to run this file.*"
        else:
            content = f"**{flagged} of {total} engines flagged this file**"
        style = "red" if flagged else "green"
    else:
        content = f"**Verdict:** {result[0]}"
        style = "yellow" if result[0] == "Clean" else "red"

    console.print(
        Panel(
            Markdown(content),
            title="VirusTotal OSINT",
            border_style=style,
        )
    )
    return result


def run_static_analysis(path: Path) -> list:
    """
    Run the static malware analysis and show each section result.

    Args:
        path (Path): The file to analyse.

    Returns:
        list: The raw static analysis result.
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
            text = display_static_finding(entry[0])
            # Skip the OS-detection entry (already shown by check_os).
            if text in OS_ENTRY_TITLES:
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


def _elapsed_text(seconds: int) -> str:
    """
    Format a wait counter as plain seconds, then "3min 42s" style.

    Args:
        seconds (int): Elapsed seconds.

    Returns:
        str: "42s" under the minute mark, "3min 42s" above it.
    """
    if seconds < 60:
        return f"{seconds}s"
    minutes, rest = divmod(seconds, 60)
    return f"{minutes}min {rest}s"


def run_dynamic_analysis(path: Path):
    """
    Run the Hybrid Analysis dynamic submission and show the result.

    Args:
        path (Path): The file to analyse.

    Returns:
        list | None: The raw dynamic analysis result.
    """
    with Status(
        "[bold blue]Submitting to Hybrid Analysis...", spinner="dots"
    ) as status:

        # Warn up front and keep a live counter on the spinner while the
        # server-side job runs, so a multi-minute wait never looks like
        # a frozen or broken program (first scans of unseen files can
        # take a long time; HA keeps the job running on its server).
        def _tick(seconds: int) -> None:
            if seconds:
                status.update(
                    f"[bold blue]Hybrid Analysis running "
                    f"({_elapsed_text(seconds)} elapsed) - the first "
                    "scan of an unseen file can take several minutes..."
                )

        result = engine.dynamic_malware_analysis(path, ai=True, progress=_tick)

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


def run_ai_assessment(
    verbose: bool = False,
    brief: str | None = None,
    required: str | None = None,
    name: str | None = None,
    findings: list[str] | None = None,
    title: str = "AI Threat Assessment",
    with_disclaimer: bool = True,
) -> str:
    """
    Send the collected data to Ollama and show the assessment.

    Args:
        verbose (bool): True for the full report (--long-ai); False for the
            short 2-3 sentence verdict the user reads to decide.
        brief (str | None): Compact facts for the short verdict; the raw
            stage dump is only sent for the long report.
        required (str | None): Verdict sentence the short answer must contain.
        name (str | None): File name, used to repair the short answer when
            the model forgot to mention it.
        findings (list[str] | None): Sandbox findings, used for the repair.
        title (str): Panel title, distinguishes the pre-decision overview
            from the post-run behaviour report.
        with_disclaimer (bool): Attach the CoreBytes disclaimer; False for
            reports about a file the sandbox already stopped.

    Returns:
        str: The assessment text shown to the user.
    """
    payload = collected_data if verbose else (brief or collected_data)
    with Status("[bold blue]Consulting AI...", spinner="dots"):
        response = ai.chat(payload, verbose=verbose)

    content = response["message"]["content"]
    if not verbose:
        content = short_verdict(content, with_disclaimer=with_disclaimer)
        if required:
            content = apply_required_verdict(
                content, required, name, findings, with_disclaimer
            )
    panel = Panel(
        Markdown(content),
        title=title,
        border_style="bold magenta",
    )
    console.print(panel)
    return content


def sandbox_stage(
    path: Path, argv: list[str], debug: bool = False, log: bool = False
) -> str | None:
    """
    Ask the user, then detonate the sample in the sandbox.

    The confirmation is the last human gate before detonation: a script
    can drive every analysis stage, but it cannot answer a Rich prompt
    without a real terminal.

    The syscall trace runs either way (the detonate policy turns it on);
    --debug and --log only decide who receives it:

      - --debug prints every trace line live in the terminal
        ([dim][strace] prefix), for short-lived runs.
      - --log streams every trace line live into the policy's app folder
        (run.log) without printing anything, for long-lived runs. When
        the log already exists the user chooses overwrite or append
        before the run starts, because the file is written from the
        first line on.

    Args:
        path (Path): The file to run.
        argv (list[str]): Arguments handed to the sample itself.
        debug (bool): Show the syscall trace stream live in the terminal.
        log (bool): Stream the syscall trace into the policy's app folder.

    Returns:
        str | None: The captured output of the run, or None when the user
            skipped the sandbox.
    """
    show_policy(path)
    verdict = str(
        Prompt.ask("[bold yellow]Do you want to run the sandbox (y/n)?[/]")
    ).lower()
    if verdict not in ["yes", "y"]:
        console.print("[yellow]Skipping sandbox.[/]")
        return None

    if log:
        # The log identity is the sample file, not the policy: a policy
        # can serve several samples, and one sample should keep one
        # timeline no matter under which policy it runs. The policy rides
        # along in the header instead. Decoupled from sandbox_home this
        # way, the log also stays outside any mounted sandbox home, so
        # the sample can never read or tamper with its own evidence.
        try:
            policy_name = describe(resolve_policy(path, None))["name"]
        except Exception:
            policy_name = "unknown"
        target = sandbox_home(str(path.name)) / "run.log"
        target.parent.mkdir(parents=True, exist_ok=True)
        append = True
        if target.exists():
            # Overwrite is the default on purpose: strace fills megabytes
            # fast, so one accidental bare enter must not silently keep
            # growing the file - a spelled-out "append" (or "a") demands
            # the decision. Both words and their one-letter shortcuts are
            # the accepted answers, and only those; anything else asks
            # again instead of guessing.
            answer: str | None = None
            while answer is None:
                typed = (
                    str(
                        Prompt.ask(
                            f"[bold yellow]run.log already exists for "
                            f"{path.name} -- overwrite (o) or append (a)?[/]",
                            default="overwrite",
                        )
                    )
                    .strip()
                    .lower()
                )
                answer = {
                    "o": "overwrite",
                    "overwrite": "overwrite",
                    "a": "append",
                    "append": "append",
                }.get(typed)
            append = answer == "append"
        handle = open(
            target,
            "a" if append else "w",
            encoding="utf-8",
        )
        # Live header: everything after it is written while the sample
        # runs, so a long-running instance can be followed with tail -f.
        handle.write(
            "\n".join(
                [
                    f"CoreBytes run log, analysis {datetime.now(UTC).isoformat()}",
                    f"file: {path.name}",
                    f"policy: {policy_name}",
                    "trace: live syscall stream (strace)",
                    "",
                ]
            )
        )
        handle.flush()
    else:
        handle = None

    try:

        def emit_trace(line: str) -> None:
            if handle is not None:
                # Same [strace] prefix as --debug, so a log reader can
                # tell the syscall evidence apart from the sample's own
                # printed output without opening the transcript twice.
                handle.write(f"[strace] {line}\n")
                handle.flush()
            elif debug:
                console.print(f"[dim][strace] {line}[/]")

        sandbox_result = engine.sandbox(path, argv, trace_consumer=emit_trace)

        if handle is not None:
            # Append the result after the live trace so the file reads
            # top-down: header, syscall evidence, transcript, verdict.
            handle.write(
                "\n".join(
                    [
                        "output:",
                        *(
                            f"  {line}" if line else ""
                            for line in str(engine.last_sandbox_output).splitlines()
                        ),
                        f"Sandbox result: {sandbox_result}",
                    ]
                )
                + "\n"
            )
        else:
            console.print(f"Sandbox result: {sandbox_result}")
        # ENOEXEC means the file targets another CPU architecture; the
        # sandbox did its part - the bytes simply cannot run on this host.
        if "ENOEXEC" in str(engine.last_sandbox_output):
            console.print(
                "[yellow]The sample cannot be detonated here: it targets "
                "another CPU architecture (exec format error).[/]"
            )
        return engine.last_sandbox_output
    finally:
        if handle is not None:
            handle.close()
