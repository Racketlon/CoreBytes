"""
CLI Stages Module

The individual analysis stages: OS check, VirusTotal OSINT, static
analysis, Hybrid Analysis, sandbox detonation and the final AI
assessment. Each stage runs one part of the engine and shows its result;
none of them decides the order, which is the pipeline's job.
"""

from datetime import UTC, datetime
from pathlib import Path

import os
import subprocess
import sys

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
from corebytes.config.configs import (
    SANDBOX_BACKGROUND_LOG_NAME,
    SANDBOX_RUN_LOG_NAME,
)
from corebytes.sandbox.background import meta_path
from corebytes.sandbox.linux.filesystem import sandbox_home
from corebytes.sandbox.linux.policy import describe, resolve_policy


def app_folder(path: Path) -> Path:
    """
    Return the app folder of one sample: logs, meta and instance home.

    The folder identity is the sample file, not the policy: a policy can
    serve several samples, and one sample should keep one timeline no
    matter under which policy it runs. The policy rides along in the
    header instead. Kept outside sandbox_home(policy) this way, the logs
    also stay out of any mounted sandbox home, so the sample can never
    read or tamper with its own evidence.

    Args:
        path (Path): The sample about to be detonated.

    Returns:
        Path: <apps>/<sample file name>.
    """
    return sandbox_home(str(path.name))


def _resolve_log_target(path: Path, log_name: str) -> tuple[Path, str]:
    """
    Return the log target and the open-mode for this detonation.

    Shared by --log (foreground run.log) and --background (the worker's
    background.log): when the log already exists the user chooses the
    mode, because the file is written from the first line on. Overwrite
    is the default on purpose: strace fills megabytes fast, so one
    accidental bare enter must not silently keep growing the file - a
    spelled-out "append" (or "a") demands the decision. Both words and
    their one-letter shortcuts are the accepted answers, and only those;
    anything else asks again instead of guessing.

    Args:
        path (Path): The sample about to be detonated.
        log_name (str): The log file name (run.log or background.log).

    Returns:
        tuple[Path, str]: (log target path, "o" or "a").
    """
    target = app_folder(path) / log_name
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        return target, "o"
    answer = None
    while answer is None:
        typed = (
            str(
                Prompt.ask(
                    f"[bold yellow]{log_name} already exists for "
                    f"{path.name} -- overwrite (o) or append (a)?[/]",
                    default="overwrite",
                )
            )
            .strip()
            .lower()
        )
        answer = {
            "o": "o",
            "overwrite": "o",
            "a": "a",
            "append": "a",
        }.get(typed)
    return target, answer


def _spawn_background(path: Path, argv: list[str]) -> str | None:
    """
    Detonate the sample detached as its own session leader.

    The worker (corebytes.sandbox.background) owns the background.log
    stream and the meta.json registry entry from its own first breath,
    so the state `corebytes ps` shows is written by the process that
    actually runs.

    Args:
        path (Path): The file to run.
        argv (list[str]): The sample's own arguments.

    Returns:
        str | None: An empty string as the sentinel for "job spawned, no
        foreground output", or None when the spawn itself failed.
    """
    target, mode = _resolve_log_target(path, SANDBOX_BACKGROUND_LOG_NAME)
    is_pyinstaller = bool(
        getattr(sys, "_MEIPASS", None) or getattr(sys, "frozen", False)
    )
    if is_pyinstaller:
        command = [
            sys.executable,
            "--worker",
            "--file",
            str(path.resolve()),
            "--log",
            str(target),
            "--log-mode",
            mode,
            "--meta",
            str(meta_path(str(path.name))),
            "--",
            *argv,
        ]
    else:
        command = [
            sys.executable,
            "-m",
            "corebytes.sandbox.background",
            "--file",
            str(path.resolve()),
            "--log",
            str(target),
            "--log-mode",
            mode,
            "--meta",
            str(meta_path(str(path.name))),
            "--",
            *argv,
        ]

    stderr_file = target.parent / "spawn.stderr"
    with open(stderr_file, "w", encoding="utf-8") as spawn_stderr:
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=spawn_stderr,
                stderr=spawn_stderr,
                start_new_session=True,
            )
        except OSError as error:
            console.print(
                Panel(
                    Text(f"Background spawn failed: {error}", style="red"),
                    title="Sandbox (background)",
                    border_style="red",
                )
            )
            return None

    console.print(
        Panel(
            Text(
                f"Detached: the sample instance is running with pid {process.pid}.\n"
                f"Live log:       tail -f {target}\n"
                f"Instance list:  corebytes --ps",
                style="green",
            ),
            title="Sandbox (background)",
            border_style="green",
        )
    )
    return ""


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


def _policy_name(path: Path) -> str:
    """
    Resolve the policy name that would confine this sample.

    Args:
        path (Path): The sample.

    Returns:
        str: The policy name, or "unknown" when resolution fails.
    """
    try:
        return describe(resolve_policy(path, None))["name"]
    except Exception:
        return "unknown"


def sandbox_stage(
    path: Path,
    argv: list[str],
    debug: bool = False,
    log: bool = False,
    background: bool = False,
) -> str | None:
    """
    Ask the user, then detonate the sample in the sandbox.

    The confirmation is the last human gate before detonation: a script
    can drive every analysis stage, but it cannot answer a Rich prompt
    without a real terminal.

    The syscall trace runs either way (the detonate policy turns it on);
    --debug, --log and --background only decide who receives it:

      - --debug prints every trace line live in the terminal
        ([dim][strace] prefix), for short-lived runs.
      - --log streams every trace line live into the sample's app folder
        (app_folder(path) / run.log) without printing anything, for
        long-lived runs. When the log already exists the user chooses
        overwrite or append before the run starts, because the file is
        written from the first line on.
      - --background detaches the detonation as its own session leader
        and returns immediately: the worker streams the same evidence
        into the app folder's background.log and reports its state in
        the folder's meta.json, which corebytes ps lists. The terminal
        stays free.

    Args:
        path (Path): The file to run.
        argv (list[str]): Arguments handed to the sample itself.
        debug (bool): Show the syscall trace stream live in the terminal.
        log (bool): Stream the syscall trace into the sample's app folder.
        background (bool): Detach the detonation; implies log.

    Returns:
        str | None: The captured output of the run (empty for a
            background job, which has no foreground output), or None when
            the user skipped the sandbox or the detach failed.
    """
    show_policy(path)
    verdict = str(
        Prompt.ask("[bold yellow]Do you want to run the sandbox (y/n)?[/]")
    ).lower()
    if verdict not in ["yes", "y"]:
        console.print("[yellow]Skipping sandbox.[/]")
        return None

    if background:
        if os.name != "posix":
            console.print(
                "[yellow]--background needs a POSIX session leader and is "
                "not supported on this OS yet; the run continues in the "
                "foreground.[/]"
            )
        else:
            if debug:
                console.print(
                    "[yellow]--debug has no terminal in a detached run; "
                    "the trace streams into background.log instead.[/]"
                )
            return _spawn_background(path, argv)

    if log:
        target, _ = _resolve_log_target(path, SANDBOX_RUN_LOG_NAME)
        # Open the log file for writing the full transcript.
        # The original implementation mistakenly used the mode "o",
        # which is not a valid Python file mode and raises a ValueError.
        # We correct this to "w" (write, truncate) so that `corebytes --log`
        # works as intended. If appending is ever desired, change to "a".
        handle = open(target, "w", encoding="utf-8")
        # Live header: everything after it is written while the sample
        # runs, so a long-lived instance can be followed with tail -f.
        handle.write(
            "\n".join(
                [
                    f"CoreBytes run log, analysis {datetime.now(UTC).isoformat()}",
                    f"file: {path.name}",
                    f"policy: {_policy_name(path)}",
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
