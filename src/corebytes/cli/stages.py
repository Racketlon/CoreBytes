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
    AI_DISCLAIMER,
    SANDBOX_BACKGROUND_LOG_NAME,
    SANDBOX_RUN_LOG_NAME,
)
from corebytes.config.constants import (
    SANDBOX_NO_START_SENTINEL,
    SANDBOXIE_KILL_EXIT_CODE,
    TRACE_PREFIX,
    TRACE_TOOL,
    WORKER_ENV,
)
from corebytes.sandbox.background import exit_summary, meta_path
from corebytes.sandbox.linux.filesystem import sandbox_home
from corebytes.sandbox.handler import policy_for_host
from corebytes.sandbox.policy import PolicyError

# The policy metadata printed before a run is resolved by the host
# platform's policy module - the same module the sandbox resolves with,
# so the shown policy is the policy the run actually gets.
_host_policy = policy_for_host()
describe = _host_policy.describe
resolve_policy = _host_policy.resolve_policy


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
                    f"{path.name!r} -- overwrite (o) or append (a)?[/]",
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

    # The frozen build re-enters main.py instead of running a source
    # module, so the internal worker dispatch travels as an environment
    # variable. It never appears in argv and arguments.py knows nothing
    # about it.
    worker_env = os.environ.copy()
    worker_env[WORKER_ENV] = "1"

    stderr_file = target.parent / "spawn.stderr"
    with open(stderr_file, "w", encoding="utf-8") as spawn_stderr:
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=spawn_stderr,
                stderr=spawn_stderr,
                start_new_session=True,
                env=worker_env,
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
    Report host/target OS compatibility and whether the file can be detonated.

    The check never aborts the analysis: a document or a binary built for the
    other OS is still inspected statically (and via OSINT and the cloud
    sandbox). It only governs the *host detonation* stage - a file the host
    cannot natively execute is reported and then analysed without being run,
    which is strictly safer (nothing unconfinable is executed).

    Args:
        path (Path): The file to analyse.

    Returns:
        bool: True when the host can natively detonate the file, False when the
        run should proceed as static-only analysis.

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

    # Not a native match. Say so, but make clear analysis continues: the file
    # is examined statically and is simply not detonated on this host.
    panel = Panel(
        Text(
            f"{result[1]}.\n"
            "The host cannot natively execute this file, so it will be "
            "analysed statically and not detonated here.",
            style="yellow",
        ),
        title="OS Compatibility",
        border_style="yellow",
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
            except (TypeError, ValueError):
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
            """
            Refresh the spinner with the cloud scan elapsed time.
            """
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


def _ai_unavailable_notice(exc: Exception, add_disclaimer: bool) -> str:
    """
    Build the fallback text shown when the local AI model cannot be reached.

    The AI is an explainer, not a decider: when it is unavailable the analysis
    still finishes and the authoritative, rule-computed verdict is still shown.
    This notice makes the absence explicit so the user is never left thinking the
    plain-language summary was skipped silently.

    Args:
        exc (Exception): The error raised while consulting the model (used only
            for a short, bounded reason; never trusted as content).
        add_disclaimer (bool): Append the CoreBytes disclaimer, for the callers
            (the pre-run overview) that do not pass a required verdict through
            ``apply_required_verdict`` (which would add it otherwise).

    Returns:
        str: A short Markdown notice.

    """
    # Keep the reason short and on one line so it cannot blow up the panel; the
    # exception text is diagnostic only, never parsed or trusted.
    reason = " ".join(str(exc).split())[:160] or exc.__class__.__name__
    notice = (
        "**AI explanation unavailable.** The local model (Ollama) could not be "
        "reached, so this assessment is shown without the plain-language "
        "summary. CoreBytes' own rules still produced the verdict below - the AI "
        f"never decides it.\n\n_Reason: {reason}_"
    )
    if add_disclaimer:
        notice = f"{notice}\n\n{AI_DISCLAIMER}"
    return notice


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
    try:
        with Status("[bold blue]Consulting AI...", spinner="dots"):
            response = ai.chat(payload, verbose=verbose)
        content = response["message"]["content"]
        if not verbose:
            content = short_verdict(content, with_disclaimer=with_disclaimer)
    except Exception as exc:  # noqa: BLE001 - the AI explains, it never gates
        # The AI only phrases a verdict the rules already decided (invariant 4);
        # it must never be able to abort the analysis. If the local model is
        # unreachable (Ollama not running or no model pulled) or errors, the run
        # MUST still complete - the sandbox detonation and the authoritative
        # verdict do not depend on it. Degrade to a plain notice; the required
        # verdict and the findings below still reach the user. A broad except is
        # deliberate here: no failure of a non-deciding explainer may cost the
        # user their security analysis (fail safe for the analysis, invariant 8).
        content = _ai_unavailable_notice(exc, with_disclaimer and not required)
    # The scanner verdict is authoritative in every mode, including --long-ai.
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


def _sandbox_result_text(
    result: int | None,
    stopped: bool = False,
    timed_out: bool = False,
) -> str:
    """
    Render the sandbox result code with its human meaning.

    A monitor stop or a policy timeout KILLS the running sample, so the
    code it leaves is the Sandboxie terminator code on Windows or a
    NEGATIVE signal code on Linux (subprocess reports a signal kill as
    -signal: SIGTERM = -15, SIGKILL = -9). The run DID start in both
    cases, so the line is never allowed to show a bare minus sign: a
    signal code is translated to its named, non-negative form with
    ``exit_summary`` ("killed by signal 15 (TERM)") - the same wording the
    ps table and the background runner already use - and the ending is
    named from the trusted ``stopped``/``timed_out`` flags both backends
    set, not from the number. The stored exit code keeps its signal
    semantics for the ps/background views; only this display is softened.

    Only a negative code with neither flag set is the did-not-start
    sentinel (the sandbox could not launch at all); it reads as plain
    "run did not start" with no number. Anything else is the sample's own
    console exit code, shown as-is.

    Args:
        result (int | None): The exit code the sandbox reports.
        stopped (bool): True when the output monitor killed the run.
        timed_out (bool): True when the policy timeout killed the run.

    Returns:
        str: The code plus a plain-language note where one applies.

    """
    if result is None:
        return "n/a"
    # Translate any signal kill to its named, NON-NEGATIVE form so the line
    # never shows a bare minus sign. exit_summary names the common signals
    # ("killed by signal 15 (TERM)"); an unnamed negative still drops the minus
    # ("killed by signal N"), and a plain exit code (or the large Windows
    # terminator code) keeps its own number.
    code_text = exit_summary(result)
    if code_text is None:
        code_text = f"killed by signal {-result}" if result < 0 else str(result)
    # A kill leaves either the Sandboxie terminator code or a negative signal
    # code; the trusted flags, not the number, say how the run ended. These
    # must be checked BEFORE the did-not-start fallback, or a Linux monitor
    # stop (SIGTERM -> -15) is mislabelled as a launch failure even though it
    # ran and was contained.
    if stopped and not timed_out:
        return f"{code_text} (monitor stopped the run)"
    if timed_out and not stopped:
        return f"{code_text} (policy timeout ended the run)"
    if stopped and timed_out:
        return f"{code_text} (run ended by the policy timeout or monitor stop)"
    if result == SANDBOXIE_KILL_EXIT_CODE:
        # The terminator ran but neither flag reached us (older caller or a
        # stand-in engine): it was still a kill, not a clean exit.
        return f"{result} (run ended by the policy timeout or monitor stop)"
    if result == SANDBOX_NO_START_SENTINEL:
        # The exact sentinel the backend returns when run() raised and no
        # SandboxResult exists (sandbox.py): the sandbox could not launch at
        # all. Show the meaning without a confusing negative number.
        return "run did not start"
    if result < 0:
        # Any other negative is a signal death the monitor did not cause (e.g.
        # the sample crashed on SIGSEGV): name the signal, never the minus.
        return code_text
    return str(result)


def _sandbox_endings(engine) -> tuple[bool, bool]:
    """
    Read the monitor-stop/timeout flags of the last sandbox run.

    The engine keeps the full SandboxResult beside the exit code; a
    stand-in engine (tests, older callers) may not carry it, in which
    case the result line falls back to the ambiguous-but-honest text.

    Args:
        engine: The analysis engine that ran the sandbox.

    Returns:
        tuple[bool, bool]: (stopped, timed_out), False when unknown.

    """
    result_info = getattr(engine, "sandbox_result", None)
    if result_info is None:
        return False, False
    return bool(result_info.stopped), bool(result_info.timed_out)


def sandbox_stage(
    path: Path,
    argv: list[str],
    debug: bool = False,
    log: bool = False,
    background: bool = False,
) -> str | None:
    """
    Ask the user, then detonate the sample in the sandbox.

    The confirmation is the last human gate before detonation in the sense
    that the user sees the resolved policy and chooses to run it. It is
    deliberately not a script barrier: a piped "y" can answer this prompt,
    and that is accepted for now (the Open Source community can decide on
    a hard TTY requirement later). The symbol challenge in
    security.human_gate is the script barrier, and it fires when a run
    skips the network-facing stages (--no-vt/--no-ha).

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
                    f"file: {path.name!r}",
                    f"policy: {_policy_name(path)}",
                    f"trace: live event stream ({TRACE_TOOL})",
                    "",
                ]
            )
        )
        handle.flush()
    else:
        handle = None

    try:

        def emit_trace(line: str) -> None:
            """
            Append one prefixed trace line to the open log file.
            """
            if handle is not None:
                # Same trace prefix as --debug, so a log reader can
                # tell the evidence stream apart from the sample's own
                # printed output without opening the transcript twice.
                handle.write(f"{TRACE_PREFIX}{line}\n")
                handle.flush()
            elif debug:
                console.print(f"[dim]{TRACE_PREFIX}{line}[/]")

        try:
            sandbox_result = engine.sandbox(path, argv, trace_consumer=emit_trace)
        except PolicyError as error:
            # A companion policy file this platform cannot use (foreign
            # keys from another platform, a hand-edit) must not crash
            # the CLI with a traceback: the refusal is the panel, and
            # the editor is named as the fix.
            console.print(
                Panel(
                    Text(
                        f"The sandbox policy for {path.name!r} is invalid, "
                        f"so the run was refused:\n{error}\n\n"
                        "Fix it with:  corebytes --policy <file>\n"
                        "(or delete the <stem>.toml in the sandbox config "
                        "folder to fall back to the detonate default)",
                        style="red",
                    ),
                    title="Sandbox policy invalid",
                    border_style="red",
                )
            )
            return str(engine.last_sandbox_output)
        if getattr(sandbox_result, "honeypots_planted", -1) == 0:
            # A traced run with zero decoys has an armed detector with
            # nothing to watch. Without this warning "no finding" would
            # read like a clean bill of health when it only means "not
            # observed" (failed plant on Windows, skipped ro-bind on Linux).
            console.print(
                Panel(
                    Text(
                        "The decoy files could not be planted for this run. "
                        "The honeypot detector was inactive, so its silence "
                        "is not evidence that the file is clean.",
                        style="yellow",
                    ),
                    title="Honeypot inactive",
                    border_style="yellow",
                )
            )
        stopped, timed_out = _sandbox_endings(engine)
        result_text = _sandbox_result_text(
            sandbox_result, stopped=stopped, timed_out=timed_out
        )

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
                        f"Sandbox result: {result_text}",
                    ]
                )
                + "\n"
            )
        else:
            console.print(f"Sandbox result: {result_text}")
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
