"""
CLI Pipeline Module

Runs an analysis from the cache check to the final report, in order. The
module owns the sequence and the caching decision; the individual stages
live in stages.py and the verdict rules in verdict.py. main.py only parses
arguments and calls run_pipeline.

Fresh file (cache miss):
    1. OSINT (VirusTotal)
    2. Static malware analysis
    3. Dynamic malware analysis (Hybrid Analysis)
    4. AI overview of the file, built from the scanner results alone
    5. The user decides whether the file may run in the sandbox
    6. The sandbox detonates the file; while it runs, the output monitor
       stops it as soon as malicious behaviour shows, the AI explains
       in 2-3 sentences why the run was ended and the file is flagged
       as malicious in the cache (behaviour beats any static guess)

Already analysed file (cache hit):
    1. No security checks and no AI overview, straight to the sandbox
    2-3. Same monitored run and behaviour report as a fresh file

--background (service-style re-run, e.g. a sandboxed browser or server):
    The analysis stages exist to inform the front decision whether an
    unknown file may run at all; a deliberately detached re-run of a file
    the user already decided on does not need them, so the pipeline goes
    straight to the sandbox policy gate and the worker. Once-flagged
    bytes (blocked cache entry) still refuse to run. Nothing is written
    to the cache: a detached run has no verdict of its own until its
    findings are read back.
"""

from pathlib import Path

from rich.panel import Panel
from rich.text import Text

from corebytes.cli.arguments import sample_arguments
from corebytes.cli.cache_view import show_cache_hit
from corebytes.cli.context import collected_data, console
from corebytes.cli.stages import (
    run_ai_assessment,
    run_dynamic_analysis,
    run_osint,
    run_static_analysis,
    sandbox_stage,
)
from corebytes.cli.verdict import (
    brief_for_short,
    osint_statement,
    required_verdict,
    sandbox_evidence,
    sandbox_inconclusive,
    static_summary,
    summary_line,
    wanted_stages,
)
from corebytes.core.analysis_cache import AnalysisCache, hash_file
from corebytes.sandbox.result import KILL_MARKER


def run_pipeline(args, path: Path, can_detonate: bool = True) -> None:
    """
    Run every needed analysis stage for one file and store the verdict.

    Order: cache lookup, OSINT, static, dynamic, AI overview, user
    decision, the monitored sandbox detonation and finally the behaviour
    report when the monitor ended the run early. A cache hit serves the
    stored facts and jumps straight to the sandbox; a VirusTotal hit stops
    before the other scanners run. --background skips the analysis stages
    entirely and only detaches the sandbox run.

    When ``can_detonate`` is False the host cannot natively execute the file
    (a document, or a binary built for the other OS). Every analysis stage
    still runs, but the sandbox detonation is skipped and the verdict rests on
    reputation and static evidence alone. Skipping a run the host cannot
    confine is strictly safer; §2.5 still holds, as static suspicion never
    blocks on its own.

    Args:
        args: Parsed CLI arguments.
        path (Path): The file to analyse.
        can_detonate (bool): Whether the host can natively detonate the file.

    """
    collected_data.clear()

    cache = AnalysisCache()
    wanted = wanted_stages(args)
    try:
        digest, size = hash_file(path)
    except OSError:
        digest, size = None, 0

    # Cached malware may not slip into a detached run either: the block
    # is checked before the --background fast path is allowed to skip
    # the analysis stages. A standing "blocked" verdict is a safety refusal,
    # not a cached convenience, so --no-cache must NOT bypass it (otherwise
    # --no-cache --no-vt would both run a known-malicious file and overwrite
    # its block with a fresh clean result). --no-cache still forces fresh
    # analysis of files that are not blocked; to re-analyse a blocked file a
    # human removes its cache entry explicitly.
    if digest:
        entry = cache.get(digest, wanted)
        if entry is not None and entry.get("blocked"):
            show_cache_hit(entry, digest, size)
            console.print(
                "[red]Blocked: this file was already identified as "
                "malicious and is not executed.[/]"
            )
            return

    # --background service run: skip the analysis stages, go straight to
    # the policy gate and the detached worker. The user's re-run intent
    # replaces the overview panels; the sandbox policy (shown next) and
    # the output monitor stay the confinement. Nothing is cached: the
    # detached run has no verdict of its own until its findings are read
    # back from meta.json / the log.
    if args.background:
        if not can_detonate:
            # --background only detaches a detonation; there is nothing to run
            # in the background when the host cannot execute the file.
            console.print(
                "[yellow]--background detonates the file in the background, "
                "but the host cannot natively execute this file, so there is "
                "nothing to run. Drop --background for a static analysis.[/]"
            )
            return
        console.print(
            "[yellow]--background: skipping the analysis stages; the "
            "sandbox policy and the output monitor are the confinement "
            "for this detached run.[/]"
        )
        sandbox_stage(
            path,
            sample_arguments(args.sample_args),
            debug=args.debug,
            log=args.log,
            background=True,
        )
        return

    # Cache hit - same bytes already analysed, no need to check again.
    if digest and not args.no_cache:
        entry = cache.get(digest, wanted)
        if entry is not None:
            show_cache_hit(entry, digest, size)
            if entry.get("blocked"):
                console.print(
                    "[red]Blocked: this file was already identified as "
                    "malicious and is not executed.[/]"
                )
                return
            # A non-detonatable file (document / foreign-OS binary) that was
            # already analysed has nothing to re-run: the stored facts above
            # are the whole answer.
            if not can_detonate:
                return
            # A file the previous run did not flag as malicious runs
            # again; the y/n prompt below stays the gate, the policy panel
            # and the monitor still apply. A flagged (blocked) file is
            # never executed.
            sandbox_output = sandbox_stage(
                path,
                sample_arguments(args.sample_args),
                debug=args.debug,
                log=args.log,
                background=args.background,
            )
            _sandbox_report(args, path, None, None, None, sandbox_output, wanted)
            # Finding #6: persist a stop earned on this re-run. Without this
            # a cache-hit file the monitor stops here was reported but never
            # blocked, so it could be detonated again next time. The block is
            # merged into the existing entry so the earlier analysis evidence
            # (osint/static/dynamic stages) is preserved, not overwritten by
            # a sparse cache-hit record.
            findings = sandbox_evidence(sandbox_output)
            if digest and findings:

                def _merge_block(entry: dict) -> dict:
                    stages = set(str(stage) for stage in (entry.get("stages") or []))
                    stages.add("sandbox")
                    entry.update(
                        {
                            "size": size or entry.get("size", 0),
                            "file": path.name,
                            "stages": sorted(stages),
                            "blocked": True,
                            "sandbox": list(findings),
                        }
                    )
                    return entry

                cache.update(digest, _merge_block)
            return

    collected_data.append(f"File name: {str(path)!r}")

    # Stage 1: OSINT
    if args.no_vt:
        console.print("[yellow]Skipping VirusTotal lookup (--no-vt).[/]")
        osint_result = ["Skipped"]
    else:
        osint_result = run_osint(path)
    collected_data.append(f"OSINT (VirusTotal): {osint_result}")

    # Stop early if VirusTotal already classified it as malicious.
    # The verdict text is already in the OSINT panel (stages.run_osint
    # shows the fact sentence and the advice), so no second panel here.
    # Stop early if VirusTotal already classified it as malicious.
    # The verdict text is already in the OSINT panel (stages.run_osint
    # shows the fact sentence and the advice), so no second panel here.
    # The gate is the real flagged shape [stats, file_type, label,
    # category] (exactly what osint_statement accepts) - not "more than
    # one line", which would also match the engine's ["Error", message]
    # output and block a clean file on a VT rate-limit page.
    statement = osint_statement(osint_result)
    if statement:
        required = required_verdict(osint_result, None, None)
        brief = brief_for_short(path, osint_result, None, None, required)
        ai_text = run_ai_assessment(
            args.long_ai, brief=brief, required=required, name=path.name
        )
        if digest:
            cache.put(
                digest,
                {
                    "size": size,
                    "file": path.name,
                    # Only stages this run actually executed — claiming
                    # static/dynamic here would fake a cache hit for a
                    # later --no-vt run and shield the file from its
                    # local analysis.
                    "stages": ["osint"],
                    "blocked": True,
                    "osint": statement,
                    "ai": ai_text,
                },
            )
        return

    # Stage 2: Static analysis
    static_result = run_static_analysis(path)
    collected_data.append(f"Static Malware Analysis: {static_result}")
    wanted.add("static")

    # Stage 3: Dynamic analysis
    if args.no_ha:
        console.print("[yellow]Skipping Hybrid Analysis (--no-ha).[/]")
        dynamic_result = None
    else:
        dynamic_result = run_dynamic_analysis(path)
        collected_data.append(f"Dynamic Malware Analysis: {dynamic_result}")

    # Stage 4: AI overview from the scanner results alone, so the user can
    # make an informed run/stop decision before anything executes.
    required = required_verdict(osint_result, dynamic_result, static_result)
    brief = brief_for_short(path, osint_result, dynamic_result, static_result, required)
    overview = run_ai_assessment(
        args.long_ai,
        brief=brief,
        required=required,
        name=path.name,
        title="AI Overview",
    )

    # Stage 5/6: the user decides, then the sandbox detonates under the
    # output monitor. Malicious behaviour ends the run early and the AI
    # explains why; a clean run needs no second assessment. When the host
    # cannot execute the file, detonation is skipped and the verdict stands
    # on the static and reputation evidence already gathered.
    if can_detonate:
        sandbox_output = sandbox_stage(
            path,
            sample_arguments(args.sample_args),
            debug=args.debug,
            log=args.log,
            background=args.background,
        )
    else:
        console.print(
            "[yellow]Static analysis only: the host cannot natively execute "
            "this file, so it is not detonated. The verdict below rests on "
            "reputation and static evidence.[/]"
        )
        sandbox_output = None
    _sandbox_report(
        args,
        path,
        osint_result,
        dynamic_result,
        static_result,
        sandbox_output,
        wanted,
        fallback_ai=overview,
        digest=digest,
        size=size,
    )


def _inconclusive_reason(sandbox_output: str | None) -> str:
    """
    Pull the human reason out of the trusted inconclusive marker.

    The reason is read only from the sandbox's own trusted kill-marker
    line (``[sandbox] signal: ...``), never from a sample-printed line: a
    sample must not be able to write the text shown beside an inconclusive
    verdict (invariant 3). The marker is single-line by construction, so
    the whole reason is the text after the marker prefix.

    Args:
        sandbox_output (str | None): The captured sandbox output.

    Returns:
        str: The reason text (capped), or "" when no marker is present.

    """
    for line in str(sandbox_output or "").splitlines():
        if line.startswith(KILL_MARKER):
            # Everything after the "signal:" prefix is the trusted reason;
            # cap it so a long launch-failure message stays a one-line note.
            return line.split(":", 1)[1].strip()[:300]
    return ""


def _sandbox_report(
    args,
    path: Path,
    osint_result,
    dynamic_result,
    static_result,
    sandbox_output: str | None,
    wanted: set[str],
    fallback_ai: str | None = None,
    digest: str | None = None,
    size: int = 0,
) -> None:
    """
    Collect the sandbox findings and report them, then store the result.

    When the monitored run showed any malicious behaviour the AI explains
    in 2-3 sentences why the file was ended; otherwise the already shown
    overview stands. The result is written to the cache either way, and a
    run the monitor stopped marks the file as blocked: the behaviour is
    the truth, so later runs of these bytes refuse to execute it.

    Args:
        args: Parsed CLI arguments.
        path (Path): The analysed file.
        osint_result: VirusTotal result (None on a cache-hit run).
        dynamic_result: Hybrid Analysis result (None on a cache-hit run).
        static_result: Static analysis result (None on a cache-hit run).
        sandbox_output (str | None): The captured sandbox output.
        wanted (set[str]): Stages this run covered.
        fallback_ai (str | None): Overview text, or None on a cache hit.
        digest (str | None): File hash, or None when it could not be taken.
        size (int): File size when the hash was taken.

    """
    sandbox_findings = sandbox_evidence(sandbox_output)
    # An un-observed run (box never started, tracer lost, or the sample
    # outran the policy timeout) is read from the trusted marker only, never
    # from a sample-printed line (invariant 3). It must not read as clean.
    inconclusive = sandbox_inconclusive(sandbox_output)
    if sandbox_findings:
        collected_data.append(f"Sandbox behaviour: {sandbox_findings}")
        required = required_verdict(
            osint_result, dynamic_result, static_result, sandbox_findings
        )
        brief = brief_for_short(
            path,
            osint_result,
            dynamic_result,
            static_result,
            required,
            sandbox_findings,
        )
        ai_text = run_ai_assessment(
            args.long_ai,
            brief=brief,
            required=required,
            name=path.name,
            findings=sandbox_findings,
            title="Sandbox stopped this file",
            with_disclaimer=False,
        )
    elif inconclusive:
        # The detonation never produced a behavioural verdict, so the
        # pre-detonation "clean" overview must not stand as a clearance
        # (invariant 8, fail closed). Override it with an explicit
        # inconclusive note that carries the trusted reason - on Windows
        # this surfaces the "relaunch as administrator" guidance - and
        # phrase it here, never through the AI (invariant 4).
        reason = _inconclusive_reason(sandbox_output)
        ai_text = (
            "The sandbox run did not complete"
            + (f" ({reason})" if reason else "")
            + ", so there is no behavioural verdict and this file is not "
            "cleared on behaviour. Rerun the analysis for a complete result."
        )
        console.print(
            Panel(
                Text(ai_text, style="yellow"),
                title="Analysis inconclusive",
                border_style="yellow",
            )
        )
    else:
        ai_text = fallback_ai

    # Never cache an un-observed run: a clean-looking entry would serve the
    # same "clean" answer on every later run of these bytes without ever
    # detonating them again. Leaving it uncached forces a real rerun.
    if digest and not inconclusive:
        static_count, static_titles = static_summary(static_result)
        # The entry may only claim stages it truly answered. "wanted"
        # stays flag-driven for the cache lookup; the claim holds only
        # real reports, because a Hybrid Analysis Timeout is a pending
        # server-side job and a VirusTotal "No Internet"/"Unknown or
        # Unseen" answer is a volatile state - the next cached run
        # re-checks them (seconds, thanks to HA's dedupe) instead of
        # being served them forever.
        covered = set(wanted)
        if "Verdict:" not in str(dynamic_result):
            covered.discard("dynamic")
        if osint_result != ["Clean"]:
            covered.discard("osint")
        cache = AnalysisCache()
        cache.put(
            digest,
            {
                "size": size,
                "file": path.name,
                "stages": sorted(covered),
                "blocked": bool(sandbox_findings),
                # The stored fact mirrors the claim above: only the real
                # ["Clean"] report (and the flagged early stop, which
                # stores the fact sentence itself) reaches the cache, so
                # no "No Internet"/"Unknown or Unseen" text ever poses as
                # a VirusTotal result.
                "osint": (
                    summary_line(osint_result) if osint_result == ["Clean"] else None
                ),
                "dynamic": summary_line(dynamic_result),
                "static_count": static_count,
                "static_titles": static_titles[:12],
                "sandbox": sandbox_findings,
                "ai": ai_text,
            },
        )
