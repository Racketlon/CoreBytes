"""
Headless services behind the PySide6 GUI.

The GUI is a *view* of the existing analysis stages. Everything here calls
the same Engine, policy modules and sandbox handler the CLI uses; no
security decision is reimplemented. No Qt imports, so the services are
testable without a display.
"""

import json
import os
import re
import shlex
import shutil
import tempfile
import threading
from copy import deepcopy
from datetime import datetime, timezone
from collections.abc import Callable
from dataclasses import dataclass, field, fields
from pathlib import Path

from corebytes.ai.ai import AI
from corebytes.ai.investigation import answer_question, stream_answer
from corebytes.gui import audit
from corebytes.analysis.static.detect_os import DetectOS
from corebytes.cli.launcher import follow_launcher
from corebytes.cli.verdict import (
    apply_required_verdict,
    brief_for_short,
    enforce_investigation_verdict,
    investigation_verdict_footer,
    required_verdict,
    sandbox_evidence,
    sandbox_inconclusive,
)
from corebytes.config.configs import (
    GUI_SETTINGS_DEFAULTS as DEFAULT_SETTINGS,
)
from corebytes.config.configs import (
    GUI_SETTINGS_PATH as SETTINGS_PATH,
)
from corebytes.config.configs import SANDBOX_CONFIG_FOLDER, SANDBOX_INSTANCE_META_NAME
from corebytes.config.constants import APPS_DIR, PROFILE_NAME_PATTERN
from corebytes.core.analysis_cache import AnalysisCache, hash_file
from corebytes.core.engine import Engine
from corebytes.sandbox.background import (
    app_folder,
    cleanup_instances as backend_cleanup_instances,
    effective_status,
    is_corebytes_worker,
    load_instances as backend_load_instances,
    pid_alive,
    reason_text,
    terminate_instance,
    write_meta,
)
from corebytes.sandbox.windows import box as windows_box
from corebytes.sandbox.handler import SandboxHandler, policy_for_host
from corebytes.sandbox.policy import mark_policy_trusted
from corebytes.sandbox.result import KILL_MARKER, SandboxResult
from corebytes.sandbox.profiles import RESERVED_PROFILES
from corebytes.sandbox.profiles import app_policies as _app_policies
from corebytes.sandbox.profiles import build_profile as _build_profile
from corebytes.sandbox.profiles import builtin_profiles as _builtin_profiles
from corebytes.sandbox.profiles import custom_profiles as _custom_profiles
from corebytes.sandbox.profiles import delete_app_policy as _delete_app_policy
from corebytes.sandbox.profiles import delete_profile as _delete_profile
from corebytes.sandbox.profiles import list_profiles as _list_profiles
from corebytes.sandbox.profiles import policy_by_name as _policy_by_name
from corebytes.sandbox.profiles import rename_profile as _rename_profile
from corebytes.sandbox.profiles import save_profile as _save_profile
from corebytes.sandbox.profiles import validate_profile_name

__all__ = [
    "RESERVED_PROFILES",
    "app_policies",
    "build_profile",
    "builtin_profiles",
    "custom_profiles",
    "delete_app_policy",
    "delete_profile",
    "list_profiles",
    "policy_by_name",
    "rename_app_policy",
    "rename_profile",
    "save_profile",
    "validate_profile_name",
]


# These wrappers pin this module's SANDBOX_CONFIG_FOLDER (which the GUI and
# its tests patch) into the shared helpers. Without them the helpers would
# read the import-time default from corebytes.config.configs instead.
def builtin_profiles() -> list[dict]:
    """
    The three shipped profiles — display only, never editable.
    """
    return _builtin_profiles()


def custom_profiles() -> list[dict]:
    """
    User-created reusable profiles from this user's config folder.
    """
    return _custom_profiles(Path(SANDBOX_CONFIG_FOLDER))


def app_policies() -> list[dict]:
    """
    Per-app companion policies from this user's config folder.
    """
    return _app_policies(Path(SANDBOX_CONFIG_FOLDER))


def list_profiles() -> list[dict]:
    """
    Built-in profiles first, then custom ones.
    """
    return _list_profiles(Path(SANDBOX_CONFIG_FOLDER))


def policy_by_name(name: str):
    """
    Resolve a profile name to a validated platform Policy.
    """
    return _policy_by_name(name, Path(SANDBOX_CONFIG_FOLDER))


def build_profile(name: str, values: dict):
    """
    Construct a validated platform Policy from profile values.
    """
    return _build_profile(name, values)


def save_profile(name: str, values: dict, config_folder=None) -> Path:
    """
    Persist a custom profile; built-in names are never writable.
    """
    return _save_profile(name, values, config_folder or Path(SANDBOX_CONFIG_FOLDER))


def rename_profile(old_name: str, new_name: str, values: dict) -> Path:
    """
    Save a profile under a new name and remove the old file.
    """
    return _rename_profile(old_name, new_name, values, Path(SANDBOX_CONFIG_FOLDER))


def delete_profile(name: str) -> bool:
    """
    Remove a custom profile file; built-ins cannot be deleted.
    """
    return _delete_profile(name, Path(SANDBOX_CONFIG_FOLDER))


def _trusted_marker_source(command_key: str, app_path: Path | None) -> Path:
    """
    Resolve the real file whose bytes the ``.trusted`` marker must bind to.

    ``mark_policy_trusted`` hashes this file, and ``resolve_policy`` later
    hashes the same resolved target, so the two MUST agree or the policy is
    distrusted and clamped to detonate (§2.1/§2.8). The bug this guards against:
    passing the bare stem (e.g. ``firefox``) made ``_file_sha256`` hash a
    non-existent path, so the marker was written without a ``sha256=`` line and
    every saved app policy fell back to detonate.

    The caller passes the resolved ``Target.path`` when it has it (the Home
    action), which is exactly what the run path hashes. The policy editors hold
    only the stem, so a command stem is re-resolved on PATH the same way
    ``Target`` builds it (``shutil.which``); a bare stem is the last resort
    (a file target with no path and not on PATH - still unhashable, but no
    worse than before).

    Args:
        command_key (str): The app/file stem the policy belongs to.
        app_path (Path | None): The resolved target path, when the caller
            has it.

    Returns:
        Path: The file to bind the trust marker to.
    """
    if app_path is not None:
        return Path(app_path)
    found = shutil.which(command_key)
    return Path(found) if found else Path(command_key)


def save_app_policy_values(
    command_key: str, values: dict, app_path: Path | None = None
) -> Path:
    """
    Save edited values for an existing per-app policy, keeping trust.

    Args:
        command_key (str): The app/file stem the policy belongs to.
        values (dict): Edited policy fields.
        app_path (Path | None): The resolved target path to bind the trust
            marker to; when None the command stem is re-resolved on PATH.

    Returns:
        Path: The saved companion policy file.

    """
    module = policy_for_host()
    # The file stem MUST stay the app key (e.g. firefox-esr), but the TOML
    # 'name' is a display label (e.g. "Firefox") exactly like the CLI's
    # --policy editor writes. build_profile() would overwrite the name with
    # the stem, so build the policy directly and keep the user's label.
    allowed = {f.name for f in fields(module.Policy)}
    clean = {key: value for key, value in values.items() if key in allowed}
    clean.setdefault("name", command_key)
    policy = module.Policy(**clean)
    folder = Path(SANDBOX_CONFIG_FOLDER)
    path = module.save_policy(policy, command_key, folder)
    # Bind the marker to the real file's bytes (not the bare stem), so the run
    # path's is_policy_trusted() hash matches and the policy is not clamped to
    # detonate.
    mark_policy_trusted(_trusted_marker_source(command_key, app_path), folder)
    return path


def rename_app_policy(old_name: str, new_name: str, values: dict) -> Path:
    """
    Save a companion policy under a new name and remove the old files.

    Args:
        old_name (str): Current app/file stem.
        new_name (str): New app/file stem typed into the editor.
        values (dict): Edited policy fields (including the new name).

    Returns:
        Path: The newly saved policy file.

    """
    folder = Path(SANDBOX_CONFIG_FOLDER)
    path = save_app_policy_values(new_name.strip(), values)
    for suffix in (".toml", ".trusted"):
        old = folder / f"{old_name}{suffix}"
        if old.is_file():
            old.unlink()
    return path


def delete_app_policy(name: str) -> bool:
    """
    Remove a per-app companion policy and its trusted marker.
    """
    return _delete_app_policy(name, Path(SANDBOX_CONFIG_FOLDER))


def profile_signature() -> tuple:
    """
    Fingerprint the policy folder so the GUI can auto-refresh on real changes.

    Returns:
        tuple: Sorted (name, mtime) pairs of every file in the sandbox
        config folder. Comparing this is cheap and avoids rebuilding the
        Profiles/Policies editors on every refresh tick.

    """
    folder = Path(SANDBOX_CONFIG_FOLDER)
    try:
        return tuple(
            sorted((path.name, path.stat().st_mtime_ns) for path in folder.iterdir())
        )
    except OSError:
        return ()


# Foreground GUI runs have no meta.json. Remember their box so the Processes
# tab can stop them just like a background instance.
ACTIVE_RUNS: dict[str, str] = {}
# Cleanup walks the instance folders and deletes them; a second click while
# one walk is in progress would race on the same directories.
CLEANUP_LOCK = threading.Lock()


def network_evidence(trace: str | None) -> list[str]:
    """
    Extract the connection lines a trace recorded, for AI questions.

    The plain-language findings only say *that* a connection was attempted;
    the exact destination lives in the trace. Pulling those lines into the
    context lets the assistant answer "which IP?" precisely.

    Args:
        trace (str | None): Raw Sysmon or strace evidence stream.

    Returns:
        list[str]: Up to 25 distinct, shortened connection lines.

    """
    lines: list[str] = []
    for raw in str(trace or "").splitlines():
        if "sysmon_connect" not in raw and "connect(" not in raw:
            continue
        snippet = raw.strip()
        if len(snippet) > 320:
            snippet = snippet[:320] + "…"
        if snippet and snippet not in lines:
            lines.append(snippet)
        if len(lines) >= 25:
            break
    return lines


class AnalysisCancelled(RuntimeError):
    """
    Raised when the user stops an analysis between stages.
    """


@dataclass
class Target:
    """
    A resolved analysis target: a file or a command with arguments.
    """

    path: Path
    argv: list[str]
    is_command: bool = False

    @property
    def intent(self) -> str:
        """
        Returns:
            str: ``app`` for commands, ``detonate`` for files.
        """
        return "app" if self.is_command else "detonate"

    @property
    def key(self) -> str:
        """
        Companion-policy stem used for this target.
        """
        return self.path.stem


def prepare_target(text: str) -> Target:
    """
    Turn a Home input into either a sample file or a runnable command.
    """
    raw = text.strip()
    if not raw:
        raise ValueError("Enter a file path or a command.")
    try:
        parts = shlex.split(raw, posix=os.name != "nt")
    except ValueError as exc:
        raise ValueError(f"Could not parse the command: {exc}") from exc
    if not parts:
        raise ValueError("Enter a file path or a command.")

    candidate = Path(parts[0]).expanduser()
    if candidate.is_file():
        return Target(candidate.resolve(), parts[1:])

    found = shutil.which(parts[0])
    if found:
        # Follow launcher scripts exactly like the CLI does. On Debian
        # /usr/bin/firefox is a script that execs /usr/bin/firefox-esr;
        # without following it the GUI would name the companion policy
        # "firefox" and apply the app default while the CLI applies the
        # user's saved "firefox-esr" (browser) policy for the same input.
        path = Path(found).resolve()
        followed = follow_launcher(path)
        if followed is not None:
            path = followed
        return Target(path, parts[1:], is_command=True)

    whole = Path(raw).expanduser()
    if whole.is_file():
        return Target(whole.resolve(), [])

    raise ValueError(f"Not a file and not a command on PATH: {parts[0]}")


@dataclass
class AnalysisReport:
    """
    Everything the GUI needs to render one analysis.
    """

    path: str
    detected_os: str
    osint: list | None = None
    static: list = field(default_factory=list)
    dynamic: list | None = None
    verdict: str = ""
    ai: str = ""
    sandbox: SandboxResult | None = None
    cached: bool = False

    @property
    def findings(self) -> list[str]:
        """
        Returns:
            list[str]: Behaviour reasons from the trusted kill markers.
        """
        if self.sandbox is None:
            return []
        return sandbox_evidence(self.sandbox.output)

    def to_context(self) -> dict:
        """
        Compact facts handed to the local AI investigation chat.

        The model (gemma3:1b) has a 4096-token context window. Feeding it
        the raw report - with thousands of decoded IoCs - filled that window
        completely and left no room to generate, so answers came back as a
        single word. Only a short evidence digest is sent: the fields the
        model actually needs to reason about a verdict.

        """
        osint = self.osint or []
        if isinstance(osint, str):
            osint = [osint]
        dynamic = self.dynamic or []
        if isinstance(dynamic, str):
            dynamic = [dynamic]
        return {
            "os": self.detected_os,
            "evidence": {
                "reputation (osint)": [str(item)[:120] for item in osint[:6]],
                "cloud_sandbox (dynamic)": [str(item)[:350] for item in dynamic[:2]],
                "static (yara/decoders)": self._compact_static(),
                "sandbox_behaviour": self.findings[:6],
                "sandbox_network": network_evidence(
                    self.sandbox.trace if self.sandbox else ""
                )[:6],
            },
            "verdict": f"{str(self.verdict)[:120]} (scanner conclusion, not evidence)",
            "summary": f"{str(self.ai)[:300]} (verdict explanation only, not evidence)",
            "sandbox": {
                "backend": self.sandbox.backend if self.sandbox else "",
                "exit_code": self.sandbox.exit_code if self.sandbox else None,
                "duration": self.sandbox.duration_seconds if self.sandbox else 0,
            },
        }

    def _compact_static(self) -> list[str]:
        """
        Summarise up to four static findings for the AI context.
        """
        summaries: list[str] = []
        for item in self.static[:4]:
            text = str(item).replace("\\n", "\n")
            title = text.split("\n", 1)[0].strip().strip("[]\"'")[:60]
            parts = [f"section: {title}"] if title else []
            yara = re.search(r"'threat_level':\s*'([^']+)'", text)
            malicious = re.search(r"'is_malicious':\s*(True|False)", text)
            rules = re.search(r"'matched_rules':\s*\[([^\]]*)\]", text)
            decoders = re.search(r"Decoders succeeded:\s*\[([^\]]*)\]", text)
            if yara:
                verdict = "not flagged" if yara.group(1) == "CLEAN" else "flagged"
                parts.append(f"YARA level: {yara.group(1)} ({verdict})")
            if malicious:
                flag = (
                    "the scanner did NOT flag it"
                    if malicious.group(1) == "False"
                    else "the scanner flagged it"
                )
                parts.append(f"malicious flag: {malicious.group(1)} ({flag})")
            if rules:
                parts.append(f"matched rules: {rules.group(1)[:80] or 'none'}")
            if decoders:
                parts.append(f"decoders: {decoders.group(1)[:80] or 'none'}")
            summaries.append("; ".join(parts)[:280])
        return summaries


def load_settings() -> dict:
    """
    Read GUI preferences, filling in defaults for missing keys.
    """
    settings = dict(DEFAULT_SETTINGS)
    try:
        stored = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        if isinstance(stored, dict):
            settings.update({k: v for k, v in stored.items() if k in settings})
    except (OSError, ValueError):
        pass
    return settings


def save_settings(settings: dict) -> Path:
    """
    Persist only known preference keys, atomically.
    """
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: settings.get(k, DEFAULT_SETTINGS[k]) for k in DEFAULT_SETTINGS}
    tmp = SETTINGS_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(clean, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(SETTINGS_PATH)
    return SETTINGS_PATH


def _verdict_from_cache(entry: dict) -> str:
    """
    Re-derive the cached verdict from the stored evidence.

    Older builds wrote a ``blocked`` flag that could stay flagged after the
    underlying evidence was clean (a bad API key, a prior kill, or a stale
    AI sentence). Trusting that flag forever made a clean file show "flagged
    by scanners" with no supporting evidence. The stored stages are the same
    ones the CLI verdict rules use, so recomputing is both faithful and
    self-healing; only a recorded sandbox finding still forces a flag.

    """
    # A recorded sandbox behaviour finding is the strongest evidence there
    # is (§5: observed behaviour beats any static guess). It is stored as a
    # non-empty list only when the monitor actually stopped the sample, so
    # it must be fed into the re-derivation and must never be dropped - a
    # clean static stage must not downgrade a behaviour-earned block.
    sandbox_findings = entry.get("sandbox")
    if not isinstance(sandbox_findings, list):
        sandbox_findings = []
    if (
        sandbox_findings
        or entry.get("osint") is not None
        or entry.get("dynamic") is not None
        or entry.get("static")
    ):
        try:
            verdict = required_verdict(
                entry.get("osint"),
                entry.get("dynamic"),
                entry.get("static") or [],
                sandbox_findings,
            )
            audit.log_action(
                "cache_verdict_derived",
                source="stages",
                verdict=verdict,
                osint=str(entry.get("osint"))[:300],
                dynamic=str(entry.get("dynamic"))[:300],
            )
            return verdict
        except Exception:
            pass
    if entry.get("sandbox") or entry.get("blocked"):
        audit.log_action(
            "cache_verdict_derived",
            source="flag",
            verdict="I suggest not to run this file.",
        )
        return "I suggest not to run this file."
    # Legacy entries stored only the AI sentence. Keep honouring a flagged
    # sentence when there is no evidence to re-derive a verdict from.
    if "I suggest not to run this file." in str(entry.get("ai") or ""):
        audit.log_action(
            "cache_verdict_derived",
            source="legacy_ai",
            verdict="I suggest not to run this file.",
        )
        return "I suggest not to run this file."
    audit.log_action(
        "cache_verdict_derived", source="default", verdict="You may run this file."
    )
    return "You may run this file."


def cache_entries() -> list[dict]:
    """
    List the stored analysis results for the Cache tab.

    Returns:
        list[dict]: One row per cached file, newest first. Every row carries
            the SHA-256 key needed to remove that single entry.

    """
    rows = []
    for digest, entry in AnalysisCache().entries().items():
        if not isinstance(entry, dict):
            continue
        rows.append(
            {
                "digest": str(digest),
                "file": str(entry.get("file") or ""),
                "size": int(entry.get("size") or 0),
                "analyzed_at": str(entry.get("analyzed_at") or ""),
                "stages": ", ".join(
                    str(stage) for stage in (entry.get("stages") or [])
                ),
                "blocked": bool(entry.get("blocked")),
            }
        )
    return sorted(rows, key=lambda row: row["analyzed_at"], reverse=True)


def repair_cache_flags() -> int:
    """
    Reconcile every cached ``blocked`` flag with its stored evidence.

    Earlier GUI builds wrote ``blocked: False`` for every analysis, so a
    flagged file looked runnable. The reverse also happened: a flagged flag
    and AI sentence stuck after the evidence was clean. Re-derive the flag
    from the stored stage results once, on startup.

    Returns:
        int: Number of entries that were corrected.

    """
    cache = AnalysisCache()
    data = cache.entries()
    changed = 0
    for entry in data.values():
        if not isinstance(entry, dict):
            continue
        verdict = _verdict_from_cache(entry)
        blocked = verdict == "I suggest not to run this file."
        if entry.get("blocked") != blocked:
            old_blocked = entry.get("blocked")
            ai_before = str(entry.get("ai") or "")[:300]
            entry["blocked"] = blocked
            changed += 1
            # A stale "flagged by scanners" explanation must not survive a
            # verdict that the stored evidence no longer supports.
            if not blocked and "flagged by the scanners" in str(entry.get("ai") or ""):
                entry["ai"] = (
                    "No scanner result in the stored evidence flagged this file."
                )
            audit.log_action(
                "cache_flag_repaired",
                file=entry.get("file"),
                verdict=verdict,
                old_blocked=old_blocked,
                new_blocked=blocked,
                ai_before=ai_before,
                ai_after=str(entry.get("ai") or "")[:300],
            )
    if changed:
        cache.save(data)
        audit.log_action("cache_flags_repaired", count=changed)
    return changed


def cached_block(file_path: Path) -> bool:
    """
    Check whether the shared cache already refuses this exact file.

    Args:
        file_path (Path): File about to be detonated.

    Returns:
        bool: True when a stored verdict flagged these bytes as malicious.

    """
    try:
        digest, _ = hash_file(file_path)
    except OSError:
        return False
    entry = AnalysisCache().get(digest, ())
    return bool(entry and entry.get("blocked"))


def clear_cache() -> int:
    """
    Remove every cached analysis result.

    Returns:
        int: Number of entries that were removed.

    """
    return AnalysisCache().clear()


def remove_cache_entry(digest: str) -> bool:
    """
    Remove one cached analysis result by its SHA-256 key.

    Args:
        digest (str): Key shown in the Cache tab.

    Returns:
        bool: True when the entry existed and was removed.

    """
    return AnalysisCache().remove(digest)


def analyze(
    file_path: Path,
    *,
    use_osint: bool | None = None,
    use_dynamic: bool | None = None,
    cancel: Callable[[], bool] | None = None,
    progress: Callable[[str], None] | None = None,
) -> AnalysisReport:
    """
    Run the analysis stages for one file and return structured results.

    The analysis cache is always used: its SHA-256 verdicts and the blocked
    flag are a safety record, so the GUI offers no way to skip them.

    Args:
        file_path (Path): File to analyse.
        use_osint (bool | None): Override the stored VT preference.
        use_dynamic (bool | None): Override the stored HA preference.
        cancel (Callable[[], bool] | None): Returns True to stop between stages.
        progress (Callable[[str], None] | None): Receives stage messages.

    Returns:
        AnalysisReport: The structured result.

    Raises:
        AnalysisCancelled: The user stopped the run between stages.

    """
    settings = load_settings()
    if use_osint is None:
        use_osint = settings["use_osint"]
    if use_dynamic is None:
        use_dynamic = settings["use_dynamic"]

    file_path = Path(file_path).resolve()
    detected = DetectOS().get_os_by_file(file_path)
    detected_os = detected[0] if detected else "Unknown"

    wanted = {"static"}
    if use_osint:
        wanted.add("osint")
    if use_dynamic:
        wanted.add("dynamic")

    digest = size = None
    try:
        digest, size = hash_file(file_path)
    except OSError:
        digest, size = None, 0

    if digest:
        entry = AnalysisCache().get(digest, wanted)
        # A blocked entry is a refusal, not just a stage result. Like the CLI,
        # serve it from the cache on every later run so the verdict cannot be
        # talked away by a different stage selection.
        if entry:
            verdict = _verdict_from_cache(entry)
            ai = entry.get("ai") or ""
            if (
                verdict != "I suggest not to run this file."
                and "flagged by the scanners" in ai
            ):
                ai = "No scanner result in the stored evidence flagged this file."
            audit.log_action(
                "analysis_cache_hit",
                digest=str(digest),
                stages=entry.get("stages"),
                blocked=entry.get("blocked"),
                verdict=verdict,
                ai=ai[:500],
                ai_sanitized=ai != entry.get("ai"),
            )
            return AnalysisReport(
                path=str(file_path),
                detected_os=detected_os,
                osint=entry.get("osint"),
                static=entry.get("static") or [],
                dynamic=entry.get("dynamic"),
                verdict=verdict,
                ai=ai,
                cached=True,
            )

    def _step(message: str) -> None:
        """
        Args:
            message (str): Human-readable stage description.


        Raises:
            AnalysisCancelled: When the user requested a stop.
        """
        if progress is not None:
            progress(message)
        if cancel is not None and cancel():
            raise AnalysisCancelled("Analysis stopped by user.")

    engine = Engine()
    _step("Static analysis …")
    osint = ["Skipped"]
    if use_osint:
        _step("VirusTotal lookup …")
        osint = engine.osint(file_path)
    static = engine.static_malware_analysis(file_path)
    dynamic = ["Skipped"]
    if use_dynamic:
        _step("Hybrid Analysis …")
        dynamic = engine.dynamic_malware_analysis(file_path)
    _step("Building verdict …")

    verdict = required_verdict(osint, dynamic, static)
    brief = brief_for_short(file_path, osint, dynamic, static, verdict)
    audit.log_action(
        "analysis_fresh_verdict",
        file=str(file_path),
        osint=str(osint)[:300],
        dynamic=str(dynamic)[:300],
        verdict=verdict,
    )
    _step("AI overview …")
    try:
        response = AI().chat(brief)
        if isinstance(response, dict):
            message = response.get("message")
            raw = (
                message.get("content")
                if isinstance(message, dict)
                else response.get("content", "")
            )
        else:
            raw = getattr(getattr(response, "message", None), "content", "")
            if raw is None:
                raw = str(response)
        ai_text = apply_required_verdict(str(raw or ""), verdict, name=file_path.name)
    except Exception as exc:
        ai_text = f"The analysis facts were collected, but the AI overview is unavailable: {exc}"

    report = AnalysisReport(
        path=str(file_path),
        detected_os=detected_os,
        osint=osint,
        static=static,
        dynamic=dynamic,
        verdict=verdict,
        ai=ai_text,
    )

    if digest:
        covered = set(wanted)
        if "Verdict:" not in str(dynamic):
            covered.discard("dynamic")
        if osint != ["Clean"]:
            covered.discard("osint")
        audit.log_action(
            "analysis_cache_write",
            digest=str(digest),
            verdict=verdict,
            blocked=verdict == "I suggest not to run this file.",
            stages=sorted(covered),
            ai=ai_text[:500],
        )
        AnalysisCache().put(
            digest,
            {
                "size": size,
                "file": file_path.name,
                "stages": sorted(covered),
                # Match the CLI: a flagged verdict is a refusal, not a
                # suggestion. Without this the GUI wrote every result as
                # blocked=False and happily re-ran flagged files.
                "blocked": verdict == "I suggest not to run this file.",
                # Keep the actual evidence for the investigation chat even
                # when a stage is not clean. Only the `stages` list decides
                # cache completeness; dropping non-Clean results here used
                # to leave cached reports with no reputation evidence.
                "osint": osint,
                "dynamic": dynamic,
                "static": static,
                "ai": ai_text,
            },
        )
    return report


def extract_pid(trace: str | None) -> int | None:
    """
    Find the sample's process id in a captured trace.

    Windows Sysmon lines carry ``process_id="…"``; strace prefixes each line
    with its pid. The newest occurrence wins.

    Args:
        trace (str | None): Raw trace evidence.

    Returns:
        int | None: The pid, or None when the trace has none.

    """
    for line in reversed(str(trace or "").splitlines()):
        match = re.search(r'process_id="(\d+)"', line)
        if not match:
            match = re.match(r"\s*(\d+)\s+(?:execve|---|<)", line)
        if match:
            return int(match.group(1))
    return None


def update_instance_meta(name: str, **fields) -> bool:
    """
    Update fields of one registry entry in place (atomic).

    Args:
        name (str): Instance name shown in Processes / ``corebytes ps``.
        **fields: Fields to merge into the stored meta.

    Returns:
        bool: True when the entry existed and was updated.

    """
    folder = _instance_folder(name)
    if folder is None:
        return False
    path = folder / SANDBOX_INSTANCE_META_NAME
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    meta.update(fields)
    try:
        write_meta(path, meta)
    except OSError:
        return False
    return True


def record_gui_run(
    file_path: Path,
    *,
    status: str,
    reason: str,
    report: "AnalysisReport | None" = None,
    pid: int | None = None,
    policy: str | None = None,
    duration: float | None = None,
) -> None:
    """
    Register a finished foreground run in the shared instance folder.

    Foreground detonations have no worker meta.json of their own. Persisting
    one here makes them show up in ``ps``, keeps the full stop reason
    available to ``--check`` and lets ``--cleanup`` remove their folders.

    Args:
        file_path (Path): The detonated sample.
        status (str): completed, stopped, timedout or failed.
        reason (str): The human-readable stop reason, if any.
        report (AnalysisReport | None): Result used for the evidence tail.


    """
    folder = app_folder(f"gui-{Path(file_path).stem}", APPS_DIR)
    if folder is None:
        return
    sandbox = report.sandbox if report is not None else None
    meta = {
        "app": Path(file_path).name,
        "sample": str(file_path),
        "file": Path(file_path).name,
        "status": status,
        "reason": reason,
        # Core fields match the CLI worker's meta.json so `corebytes ps` and
        # the GUI Processes tab describe either launch path identically.
        "pid": (
            pid
            if pid is not None
            else (
                sandbox.pid
                if sandbox and sandbox.pid
                else extract_pid(sandbox.trace if sandbox else "")
            )
        ),
        "policy": policy or "-",
        "argv": [],
        "exit_code": sandbox.exit_code if sandbox else None,
        "duration": duration,
        "backend": sandbox.backend if sandbox else "",
        "trace_tail": (sandbox.trace or "")[-4000:] if sandbox else "",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "source": "gui",
    }
    try:
        write_meta(folder / SANDBOX_INSTANCE_META_NAME, meta)
    except (OSError, ValueError):
        pass


def resolve_auto_policy(file_path: Path, intent: str | None):
    """
    Resolve the "(auto)" policy exactly like the run service does.

    A companion TOML named after the sample wins; otherwise the built-in
    policy for the resolved intent (detonate/app/browser) applies. Using the
    same helper for the confirmation dialog and the worker keeps the shown
    policy identical to the one actually enforced.

    Args:
        file_path (Path): The target file or command path.
        intent (str | None): Resolved target intent.

    Returns:
        Policy: The platform policy to confirm and apply.

    """
    module = policy_for_host()
    if not intent:
        return module.resolve_policy(file_path)
    companion = Path(SANDBOX_CONFIG_FOLDER) / f"{Path(file_path).stem}.toml"
    if companion.is_file():
        # Security boundary (§2.1): a companion TOML must pass through the
        # platform resolver, which clamps it to the hard detonate policy
        # unless the user wrote an explicit .trusted marker. Calling
        # load_policy() here applied the sample's own network/seccomp
        # settings verbatim, letting an untrusted file choose its own
        # confinement.
        return module.resolve_policy(file_path, SANDBOX_CONFIG_FOLDER)
    return module.default_policy(intent)


def _executable_sample(file_path: Path, policy):
    """
    Make a sample runnable when the file itself has no execute bit.

    Samples downloaded from a web UI often arrive as ``-rw-r--r--``. bwrap
    execvp's the file directly, so such a sample dies with EACCES before any
    behaviour can be observed. A private copy keeps the original untouched,
    gets the execute bit and is added to the policy's read grants so bwrap
    can see it inside the sandbox.

    Args:
        file_path (Path): The original sample.
        policy: The confirmed platform policy.

    Returns:
        tuple: Runnable path, matching policy and an optional cleanup callable.

    """
    if os.name != "posix" or os.access(file_path, os.X_OK):
        return file_path, policy, None
    folder = Path(tempfile.mkdtemp(prefix="corebytes-sample-"))
    copy = folder / file_path.name
    shutil.copy2(file_path, copy)
    copy.chmod(0o700)
    runnable_policy = deepcopy(policy)
    runnable_policy.fs_read = list(getattr(policy, "fs_read", [])) + [str(folder)]
    audit.log_action("sample_made_executable", file=str(file_path), copy=str(copy))
    return copy, runnable_policy, lambda: shutil.rmtree(folder, ignore_errors=True)


def run_sandbox(
    file_path: Path,
    *,
    intent: str | None = None,
    argv: list[str] | None = None,
    profile: str | None = None,
    policy=None,
    confirm: Callable[[str], bool] | None = None,
    trace_consumer: Callable[[str], None] | None = None,
    pid_consumer: Callable[[int], None] | None = None,
    with_analysis: bool = False,
) -> AnalysisReport | None:
    """
    Detonate one file after an interactive confirmation.

    Args:
        with_analysis (bool): Also run the scanner/AI analysis stages. A
            plain "Run in sandbox" click must NOT do this: it silently
            uploaded the sample to Hybrid Analysis and wrote a verdict to
            the shared cache, which then flagged later runs.

    """
    file_path = Path(file_path).resolve()
    detected = DetectOS().get_os_by_file(file_path)
    detected_os = detected[0] if detected else "Unknown"
    if policy is None and profile:
        policy = policy_by_name(profile)
    if policy is None:
        policy = resolve_auto_policy(file_path, intent)

    if confirm is not None and not confirm(json.dumps(policy.__dict__, default=str)):
        return None

    box_name = windows_box.box_name(policy.name)
    ACTIVE_RUNS[file_path.name] = box_name
    # Register the run immediately so Processes can show and stop it while
    # it is still live, not only after the worker finishes.
    record_gui_run(file_path, status="running", reason="", policy=policy.name)
    audit.log_action(
        "sandbox_service_start",
        file=str(file_path),
        box=box_name,
        policy=policy.name,
        intent=policy.intent,
        network=policy.network,
        home_mode=policy.home_mode,
        trace=policy.trace,
        timeout=policy.timeout,
    )
    runnable_path, runnable_policy, cleanup = _executable_sample(file_path, policy)
    try:
        handler = SandboxHandler(detected_os)
        code = handler.run_sandbox(
            runnable_path,
            argv=argv,
            policy=runnable_policy,
            trace_consumer=trace_consumer,
            pid_consumer=pid_consumer,
        )
        last = handler.last_result
        if last is None:
            last = SandboxResult(
                exit_code=code,
                timed_out=False,
                duration_seconds=0,
                backend="unknown",
                stopped=False,
                output=handler.last_output,
            )
        audit.log_action(
            "sandbox_service_result",
            box=box_name,
            exit_code=last.exit_code,
            stopped=last.stopped,
            timed_out=last.timed_out,
            output_tail=str(last.output)[-800:],
        )

        if with_analysis:
            report = analyze(file_path)
            verdict_before = report.verdict
        else:
            # A sandbox-only run does not re-run the scanners or upload
            # anything, but a behaviour finding IS a safety verdict: store it
            # so the file is refused on later runs (the same "blocked" record
            # a full analysis would write). Preserve any existing stage
            # results so a prior analysis is never downgraded.
            report = AnalysisReport(
                path=str(file_path),
                detected_os=detected_os,
                osint=["Not analyzed (sandbox-only run)"],
                static=[],
                dynamic=["Not analyzed (sandbox-only run)"],
                verdict="Sandbox run completed; no policy stop observed.",
                ai=(
                    f"Sandbox run under policy {policy.name!r} ({last.backend}): "
                    f"exit code {last.exit_code}, duration {last.duration_seconds}s. "
                    "No behaviour findings were observed."
                ),
            )
            verdict_before = report.verdict
        report.sandbox = last
        if sandbox_inconclusive(last.output):
            # A lost tracer or a user stop says nothing about the file.
            # Never turn it into a scanner flag or invent malicious AI prose.
            report.verdict = "Analysis inconclusive — the sandbox run ended before monitoring was complete."
            report.ai = (
                "The sandbox run ended before monitoring was complete, so no "
                "behavioural verdict is available. The file was not flagged by "
                "the scanners; rerun the analysis for a complete result."
            )
        elif report.findings:
            report.verdict = "I suggest not to run this file."
            report.ai = (
                "The sandbox stopped this file: "
                + ", ".join(report.findings)
                + ". I suggest not to run this file."
            )
        audit.log_action(
            "sandbox_verdict_source",
            box=box_name,
            source=(
                "inconclusive"
                if sandbox_inconclusive(last.output)
                else ("kill_markers" if report.findings else "from_analyze")
            ),
            findings=report.findings,
            kill_marker_lines=[
                line[:300]
                for line in str(last.output or "").splitlines()
                if line.startswith(KILL_MARKER)
            ],
            verdict_before=verdict_before,
            verdict=report.verdict,
            ai=report.ai[:800],
            cached=report.cached,
        )
        status = (
            "stopped"
            if last.stopped
            else ("timedout" if last.timed_out else "completed")
        )
        reason = ", ".join(report.findings) or (
            f"exit code {last.exit_code}" if last.exit_code not in (0, None) else ""
        )
        # Persist a behaviour verdict from a sandbox-only run. The scanners
        # were not re-run here, so keep any existing stage results and only
        # add the sandbox evidence + blocked flag. Without this, a file the
        # sandbox just stopped could be detonated again on the next run.
        if not with_analysis:
            try:
                digest, size = hash_file(file_path)
                if digest and report.findings:
                    # Atomic read-modify-write: merge the behaviour block into
                    # the existing entry under the cache lock so a concurrent
                    # writer cannot drop either the block or the earlier stages.
                    def _merge_block(record: dict) -> dict:
                        covered = set(str(x) for x in (record.get("stages") or []))
                        covered.add("sandbox")
                        record.update(
                            {
                                "size": size or record.get("size", 0),
                                "file": file_path.name,
                                "stages": sorted(covered),
                                "blocked": True,
                                "sandbox": list(report.findings),
                                "ai": report.ai,
                            }
                        )
                        return record

                    AnalysisCache().update(digest, _merge_block)
                    audit.log_action(
                        "sandbox_cache_write",
                        digest=str(digest),
                        blocked=True,
                        findings=report.findings,
                    )
            except OSError:
                pass
        record_gui_run(
            file_path,
            status=status,
            reason=reason,
            report=report,
            policy=policy.name,
            duration=last.duration_seconds,
        )
        audit.log_action("sandbox_service_report_done", box=box_name)
        return report
    finally:
        if cleanup is not None:
            cleanup()
        ACTIVE_RUNS.pop(file_path.name, None)


def save_app_policy(
    command_key: str, profile_name: str, app_path: Path | None = None
) -> Path:
    """
    Store a companion policy so an app command always uses it.

    Args:
        command_key (str): The command stem, e.g. ``wireshark``.
        profile_name (str): The profile to copy the values from.
        app_path (Path | None): The resolved target path to bind the trust
            marker to; when None the command stem is re-resolved on PATH.

    Returns:
        Path: The saved companion policy file.

    Raises:
        ValueError: If the command stem or profile name is invalid.

    """
    if not re.fullmatch(PROFILE_NAME_PATTERN, command_key):
        raise ValueError("App name may contain only letters, digits, - and _.")
    values = dict(policy_by_name(profile_name).__dict__)
    values["name"] = command_key
    module = policy_for_host()
    path = module.save_policy(
        module.Policy(**values), command_key, Path(SANDBOX_CONFIG_FOLDER)
    )
    # The user chose this policy for the app: mark it trusted so the resolver
    # does not sanitise it back to the detonate defaults on the next run. Bind
    # the marker to the real file's bytes (not the bare stem) so the run path's
    # is_policy_trusted() hash matches (§2.1/§2.8).
    mark_policy_trusted(
        _trusted_marker_source(command_key, app_path), Path(SANDBOX_CONFIG_FOLDER)
    )
    return path


def investigate(
    question: str,
    report: AnalysisReport | None,
    stream: Callable[[str], None] | None = None,
) -> str:
    """
    Ask the local model about the facts of the last analysis.

    Args:
        question (str): The user's question.
        report (AnalysisReport | None): Source of the grounded facts.
        stream (Callable[[str], None] | None): Receives each answer chunk as
            it arrives, so the GUI can write live output.

    Returns:
        str: The complete answer.

    """
    context = report.to_context() if report else None
    # The local model may never be the decider (§2.4): CoreBytes' computed
    # verdict is appended to the answer as the single authoritative statement,
    # and any verdict sentence the model invented is stripped.
    required = report.verdict if report else None
    model = load_settings()["ai_model"]
    audit.log_action(
        "ai_investigate_start",
        question=question,
        model=model,
        context_chars=len(str(context)) if context else 0,
        streaming=stream is not None,
    )
    if stream is None:
        answer = enforce_investigation_verdict(
            answer_question(question, context, model=model), required
        )
        audit.log_action(
            "ai_investigate_answer",
            question=question,
            answer=answer,
            answer_chars=len(answer),
        )
        return answer
    parts: list[str] = []
    for chunk in stream_answer(question, context, model=model):
        parts.append(chunk)
        stream(chunk)
    answer = enforce_investigation_verdict("".join(parts), required)
    if required:
        # Push the authoritative verdict into the live chat too, after the
        # model's streamed text.
        stream(f"\n\n{investigation_verdict_footer(required)}")
    audit.log_action(
        "ai_investigate_answer",
        question=question,
        answer=answer,
        answer_chars=len(answer),
        chunk_count=len(parts),
    )
    return answer


def list_instances() -> list[dict]:
    """
    Read the background instance registry for the Processes tab.
    """
    # The CLI `ps` table reads the same registry through the same helper.
    instances = []
    for name, meta in backend_load_instances(APPS_DIR):
        meta.setdefault("app", name)
        # Reconcile stored "running" against the live PID so a normally
        # closed app stops showing as running. The stable part of the row
        # stays exactly what the CLI `ps` helper reports.
        meta["status"] = effective_status(meta, alive=pid_alive)
        instances.append(meta)
    return instances


def cleanup_instances() -> dict:
    """
    Remove folders of finished background instances, like --cleanup.

    Returns:
        dict: Removed names, failures and the new instance count.

    """
    removed: list[str] = []
    failed: list[str] = []
    if not CLEANUP_LOCK.acquire(blocking=False):
        audit.log_action("instances_cleanup_busy")
        return {
            "removed": removed,
            "failed": failed,
            "remaining": len(list_instances()),
            "busy": True,
        }
    try:
        # Same removal rules as `corebytes --cleanup`, in one shared helper.
        removed, failed = backend_cleanup_instances(APPS_DIR)
        remaining = len(list_instances())
    finally:
        CLEANUP_LOCK.release()
    audit.log_action("instances_cleaned", removed=removed, failed=failed)
    return {
        "removed": removed,
        "failed": failed,
        "remaining": remaining,
        "busy": False,
    }


def _instance_folder(name: str) -> Path | None:
    """
    Resolve a displayed instance name to its registry folder.

    Background runs use the policy name as folder, foreground GUI runs use a
    ``gui-`` prefix but show the sample name in the table. Match both so
    ``--check`` and ``--kill`` work on either.

    Args:
        name (str): Name shown in the Processes table.

    Returns:
        Path | None: The contained folder, or None when no instance matches.

    """
    direct = app_folder(name, APPS_DIR)
    if direct is not None and (direct / SANDBOX_INSTANCE_META_NAME).is_file():
        return direct
    if not APPS_DIR.exists():
        return None
    for folder in APPS_DIR.iterdir():
        if not folder.is_dir():
            continue
        try:
            meta = json.loads((folder / SANDBOX_INSTANCE_META_NAME).read_text())
        except (OSError, ValueError):
            continue
        if isinstance(meta, dict) and (meta.get("app") == name or folder.name == name):
            return folder
    return None


def check_instance(name: str, lines: int = 20) -> str:
    """
    Return the recorded status and the last evidence lines of one run.
    """
    folder = _instance_folder(name)
    if folder is None:
        return "Invalid instance name."
    try:
        meta = json.loads((folder / SANDBOX_INSTANCE_META_NAME).read_text())
    except (OSError, ValueError):
        return "No registry entry for this instance."
    log = Path(meta.get("log") or folder / "background.log")
    tail: list[str] = []
    if log.is_file():
        try:
            tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[
                -lines:
            ]
        except OSError:
            tail = []
    if not tail and meta.get("trace_tail"):
        tail = str(meta["trace_tail"]).splitlines()[-lines:]
    reason = reason_text(meta)
    lines = [
        f"app: {meta.get('app', name)}",
        f"status: {meta.get('status', '-')}"
        + (
            f" (effective: {effective_status(meta, alive=pid_alive)})"
            if effective_status(meta, alive=pid_alive) != meta.get("status")
            else ""
        ),
        f"file: {meta.get('file') or meta.get('sample') or '-'}",
        f"backend: {meta.get('backend', '-')}",
        f"exit code: {meta.get('exit_code', '-')}",
        f"pid: {meta.get('pid', '-')}",
        f"reason: {reason}",
    ]
    if meta.get("source") == "gui":
        lines.append("source: GUI detonation")
    lines += ["--- last evidence lines ---", *tail]
    return "\n".join(lines)


def stop_run(name: str) -> bool:
    """
    Stop a foreground GUI run by terminating its Sandboxie box.

    Args:
        name (str): The file name shown in the Processes table.

    Returns:
        bool: True when an active box was found and terminated.

    """
    # Same termination helper the CLI uses, with GUI-tagged entries allowed.
    stopped = (
        terminate_instance(
            name,
            allow_gui=True,
            root=APPS_DIR,
            alive=pid_alive,
            worker_check=is_corebytes_worker,
        )
        == 0
    )
    box_name = ACTIVE_RUNS.pop(name, None)
    if box_name:
        windows_box.terminate_box(box_name)
        stopped = True
    if stopped:
        audit.log_action("gui_run_terminated", app=name, box=box_name)
    return stopped


def kill_instance(name: str) -> int:
    """
    Stop one background instance via the shared CLI termination helper.
    """
    result = terminate_instance(
        name,
        allow_gui=True,
        root=APPS_DIR,
        alive=pid_alive,
        worker_check=is_corebytes_worker,
    )
    return 0 if result == 0 else 1
