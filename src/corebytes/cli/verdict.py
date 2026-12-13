"""
CLI Verdict Module

Turns raw stage results into the two things the user is shown at the end:
a hard run/safe verdict the model is not allowed to change, and a short
list of plain facts for the AI to phrase into a sentence.

The verdict is deliberately computed from the scanner results only. A
small local model happily turns a reverse shell into "You may run this
file", so the model is never trusted with the decision itself.
"""

import re
from pathlib import Path

from corebytes.ai.ai import short_verdict
from corebytes.sandbox.result import KILL_MARKER
from corebytes.config.constants import (
    STATIC_DOCUMENT_MARKER_KEY,
    STATIC_YARA_MARKER_KEY,
)
from corebytes.config.configs import (
    AI_DISCLAIMER,
    IOC_ENDPOINT_PATTERN,
    IOC_FP_IP_THRESHOLD,
    IOC_NOISE_SECTION_PREFIXES,
    IOC_SHORT_VERDICT_LINE_LIMIT,
    IOC_SHORT_VERDICT_MAX_CHARS,
    IOC_SHORT_VERDICT_MAX_SENTENCES,
)

# Static-analysis entry titles that only report the detected OS. They are
# shown by the OS-compatibility check, not as a findings panel.
OS_ENTRY_TITLES = ("Windows", "Linux", "MacOS", "Unknown")

# Indicator fields inside the printed IOCResult(...) of a static finding.
_IOC_FIELD = re.compile(
    r"\b(ips|urls|domains|ports|commands|file_paths|apis|dlls|"
    r"socket_structures)=\[([^\]]*)\]"
)
_YARA_MALICIOUS = re.compile(r"'is_malicious': True")
_YARA_LEVEL = re.compile(r"'threat_level': '([A-Z]+)'")


def _trusted_yara_verdict(static_result) -> dict | None:
    """
    Return the engine's trusted, structured YARA verdict, if present.

    The engine attaches a ``{STATIC_YARA_MARKER_KEY: {...}}`` dict element to
    the static-analysis result list. Reading maliciousness from that element
    (rather than regexing the per-section free text, which embeds attacker-
    controlled section names and decoded strings) means a crafted sample can
    neither forge a YARA hit nor hide a real one. Returns None when there is no
    marker - e.g. a legacy cached entry or a plain string result - so callers
    fall back to the best-effort regex for those.

    Args:
        static_result: The static-analysis result (list, string or None).

    Returns:
        dict | None: The marker's inner verdict dict, or None when absent.

    """
    if isinstance(static_result, list):
        for element in static_result:
            if isinstance(element, dict) and STATIC_YARA_MARKER_KEY in element:
                inner = element[STATIC_YARA_MARKER_KEY]
                return inner if isinstance(inner, dict) else None
    return None


def _trusted_document_verdict(static_result) -> dict | None:
    """
    Return the engine's trusted, structured document verdict, if present.

    The engine attaches a ``{STATIC_DOCUMENT_MARKER_KEY: {...}}`` dict element
    for a document (PDF/Office/OLE/RTF). As with the YARA marker, reading the
    verdict from this element rather than the free-text panel means a crafted
    document can neither forge nor hide the signal. ``is_malicious`` is True only
    on a high-confidence execution indicator found in actionable context, which
    does not occur in benign documents. Returns None when there is no marker
    (a non-document file, or a legacy cached entry).

    Args:
        static_result: The static-analysis result (list, string or None).

    Returns:
        dict | None: The marker's inner verdict dict, or None when absent.

    """
    if isinstance(static_result, list):
        for element in static_result:
            if isinstance(element, dict) and STATIC_DOCUMENT_MARKER_KEY in element:
                inner = element[STATIC_DOCUMENT_MARKER_KEY]
                return inner if isinstance(inner, dict) else None
    return None


# A verdict sentence the model may have written on its own.
_VERDICT_SENTENCE = re.compile(
    r"\b(You may run this file|I suggest not to run this file)\b\.?"
)


def wanted_stages(args) -> set[str]:
    """
    Return the stages this invocation asks for.

    Args:
        args: Parsed CLI arguments with the no_vt and no_ha flags.

    Returns:
        set[str]: The stage names a cached entry must cover.

    """
    wanted = {"static"}
    if not args.no_vt:
        wanted.add("osint")
    if not args.no_ha:
        wanted.add("dynamic")
    return wanted


def summary_line(result) -> str | None:
    """
    Return the first line of a stage result (verdict or threat string).

    Args:
        result: A stage result, either a list or a plain string.

    Returns:
        str | None: The first line, or None when there is no result.

    """
    if result is None:
        return None
    if isinstance(result, list):
        return str(result[0]) if result else None
    return str(result)


def _osint_has_hit(osint_result) -> bool:
    """
    Tell whether a VirusTotal stage result actually reports a detection.

    A length test ("more than one line") used to flag clean files on a
    rate-limit/error response. This checks the value instead: the GUI engine
    returns ``["Clean"]``/``["Unknown or Unseen"]``/``["No Internet"]``/
    ``["Error", msg]`` or ``[label, category]`` for a real detection, while
    the CLI (ai=True) returns a stats dict first.

    Args:
        osint_result: The OSINT stage result.

    Returns:
        bool: True when the result carries a real detection.

    """
    if isinstance(osint_result, str):
        osint_result = [osint_result]
    if not isinstance(osint_result, (list, tuple)) or not osint_result:
        return False
    first = osint_result[0]
    if isinstance(first, dict):
        return osint_statement(osint_result) is not None
    text = str(first).strip().lower()
    if not text:
        return False
    clean = (
        "clean",
        "unknown or unseen",
        "no internet",
        "error",
        "skipped",
        "not analyzed",
    )
    return not any(text.startswith(prefix) for prefix in clean)


def required_verdict(
    osint_result, dynamic_result, static_result, sandbox_findings=None
) -> str:
    """
    Decide from the scanner results whether the file may be run.

    Only hard signals count: VirusTotal detections, a YARA match, a Hybrid
    Analysis verdict and, above all, what the sample actually did inside
    the sandbox. Raw indicator strings are ignored because static binaries
    produce plenty of them by accident. When VirusTotal carries real
    detection counts the verdict carries the fact itself, not just the
    advice — so the model can never write "nothing dangerous was found"
    next to a 20-of-64 flag again.

    Args:
        osint_result: VirusTotal result.
        dynamic_result: Hybrid Analysis result.
        static_result: Static analysis result.
        sandbox_findings (list[str] | None): Behaviours seen in the sandbox.

    Returns:
        str: The verdict sentence, never left to the model.

    """
    hits: list[str] = []
    if _osint_has_hit(osint_result):
        hits.append("VirusTotal")
    # Prefer the engine's trusted, structured YARA verdict; only fall back to
    # the regex over the stringified result for legacy / string-only inputs
    # (e.g. old cached entries), which cannot carry the marker.
    trusted_yara = _trusted_yara_verdict(static_result)
    if trusted_yara is not None:
        yara_hit = bool(trusted_yara.get("is_malicious"))
    else:
        yara_hit = bool(_YARA_MALICIOUS.search(str(static_result)))
    if yara_hit:
        hits.append("YARA")
    # A document execution indicator (powershell/cmd/WScript.Shell in a
    # decompiled macro, a DDE field or a PDF launch/JS action) is a trusted
    # static scanner fact, the same tier as a YARA hit - not mere structural
    # suspicion - so it moves the verdict (§2.5, narrow high-confidence case).
    document = _trusted_document_verdict(static_result)
    if document is not None and document.get("is_malicious"):
        hits.append("Document")
    if sandbox_findings:
        hits.append("Sandbox")

    ha = summary_line(dynamic_result) or ""
    detect = re.search(r"Anti-Virus Detect:\s*(\d+)", ha)
    if detect and detect.group(1) != "0":
        hits.append("Hybrid Analysis")
    verdict = re.search(r"Verdict:\s*(.+?)(?:\s+Signatures:|$)", ha)
    if verdict:
        text = verdict.group(1).strip().lower()
        # Only an explicit malicious/suspicious verdict counts. "whitelisted",
        # "unknown", timeouts and API errors are not evidence of malice; the
        # old allowlist treated everything outside three strings as a hit and
        # falsely flagged clean files (e.g. chrome.exe, Verdict: whitelisted).
        clean = {
            "none",
            "no specific threat",
            "undetected",
            "whitelisted",
            "unknown",
            "clean",
            "",
        }
        if text not in clean:
            hits.append("Hybrid Analysis")

    if not hits:
        return "You may run this file."
    statement = osint_statement(osint_result)
    if statement:
        return f"{statement}. I suggest not to run this file."
    return "I suggest not to run this file."


def apply_required_verdict(
    text: str,
    required: str,
    name: str | None = None,
    findings: list[str] | None = None,
    with_disclaimer: bool = True,
) -> str:
    """
    Replace any verdict the model invented with the scanner's verdict.

    The model's explanation is capped first (2 sentences / 220 characters)
    so the required verdict sentence can never be pushed out by the overall
    character cap. When the scanners flagged the file as dangerous, the
    model's own prose is dropped entirely and replaced with the factual
    flagged sentence (plus sandbox behaviour, when seen) — evidence beats
    a small model's guess, so a "nothing dangerous was found" claim can
    never survive next to a VirusTotal or sandbox flag. If the model
    forgot to name the file (a small model often does), its prose is
    dropped as well.

    Args:
        text (str): The model's raw answer.
        required (str): The verdict sentence that must appear.
        name (str | None): The file name the answer should mention.
        findings (list[str] | None): Sandbox behaviours, if any.
        with_disclaimer (bool): Attach the CoreBytes disclaimer sentence;
            False for reports about a file the sandbox already stopped.

    Returns:
        str: The short verdict with the required sentence attached.

    """
    needs_removal_of_model_prose = bool(required) and not required.startswith(
        "You may run"
    )
    body = text
    if AI_DISCLAIMER in body:
        body = body[: body.index(AI_DISCLAIMER)]
    body = _VERDICT_SENTENCE.sub(" ", body)
    body = short_verdict(
        body.strip(),
        max_sentences=IOC_SHORT_VERDICT_MAX_SENTENCES,
        max_chars=IOC_SHORT_VERDICT_MAX_CHARS,
        with_disclaimer=False,
    )
    if AI_DISCLAIMER in body:
        body = body[: body.index(AI_DISCLAIMER)]
    body = body.strip()
    forgets_file = bool(name) and name not in body
    # A file name is untrusted input; quote it so an injected instruction in a
    # name can never appear as prose in the trusted verdict panel.
    safe_name = repr(name) if name else None
    if needs_removal_of_model_prose:
        # A flagged file: evidence replaces the model's story entirely,
        # which otherwise tends to contradict the scanners ("nothing
        # dangerous was found" next to a 20-of-64 flag). The verdict
        # sentence itself still arrives appended below.
        if findings:
            body = (
                f"The file {safe_name} {_join_behaviour(findings)}."
                if name
                else _join_behaviour(findings) + "."
            )
        else:
            body = f"The file {safe_name} was flagged by the scanners." if name else ""
    elif forgets_file:
        if findings:
            body = f"The file {safe_name} {_join_behaviour(findings)}."
        else:
            body = f"The file {safe_name} was checked and nothing dangerous was found."
    return short_verdict(f"{body} {required}".strip(), with_disclaimer=with_disclaimer)


def investigation_verdict_footer(required: str) -> str:
    """
    Build the authoritative verdict line appended to an investigation answer.

    Args:
        required (str): CoreBytes' computed verdict sentence.

    Returns:
        str: A clearly labelled, trusted verdict line.

    """
    return (
        "CoreBytes verdict (computed from the collected evidence, not written "
        f"by the model): {required}"
    )


def enforce_investigation_verdict(answer: str, required: str | None) -> str:
    """
    Keep the investigation chat from inventing its own run/stop verdict.

    The local model only phrases facts (§2.4): it never decides whether a
    file may run. Any canonical verdict sentence it emitted is stripped, and
    CoreBytes' computed verdict is appended as the single authoritative
    statement, so a chat answer can neither stand in place of nor contradict
    the real verdict with a decision of its own.

    Args:
        answer (str): The model's raw chat answer.
        required (str | None): CoreBytes' computed verdict for this analysis.

    Returns:
        str: The answer with any invented verdict sentence removed and the
            computed verdict appended. Unchanged when there is no computed
            verdict to enforce (e.g. the user has not analysed a file yet).

    """
    if not required:
        return answer
    body = _VERDICT_SENTENCE.sub(" ", answer)
    body = re.sub(r"[ \t]{2,}", " ", body).strip()
    footer = investigation_verdict_footer(required)
    return f"{body}\n\n{footer}".strip() if body else footer


def brief_for_short(
    path: Path,
    osint_result,
    dynamic_result,
    static_result,
    required: str | None = None,
    sandbox_findings: list[str] | None = None,
) -> str:
    """
    Build the compact list of facts for the short verdict.

    The full stage output is a dump of Python objects and confuses a small
    model, so the short verdict only ever sees these plain key/value facts.

    Args:
        path (Path): The analysed file.
        osint_result: VirusTotal result.
        dynamic_result: Hybrid Analysis result.
        static_result: Static analysis result.
        required (str | None): The verdict sentence that must appear.
        sandbox_findings (list[str] | None): Behaviours seen in the sandbox.

    Returns:
        str: The fact list handed to the model.

    """
    text = str(static_result)
    try:
        size_line = f"File size: {path.stat().st_size} bytes"
    except OSError:
        size_line = "File size: unknown"
    lines = [
        f"File name: {path.name!r}",
        size_line,
    ]
    if required and required.startswith("I suggest"):
        lines.append(
            "Scanner result: this file is dangerous, it was flagged by the scanners."
        )
    elif required:
        lines.append("Scanner result: no threat found, the file looks harmless.")
    if sandbox_findings:
        lines.append("Sandbox behaviour: " + "; ".join(sandbox_findings))
    osint_line = _one_line(osint_statement(osint_result) or summary_line(osint_result))
    if osint_line:
        lines.append(f"VirusTotal: {osint_line}")
    dynamic_line = _one_line(summary_line(dynamic_result))
    if dynamic_line:
        lines.append(f"Hybrid Analysis: {dynamic_line}")

    # The YARA level and malicious flag come from the engine's trusted marker
    # when present, so section names / decoded strings cannot forge or hide
    # them; only a legacy string result falls back to the free-text regex.
    trusted_yara = _trusted_yara_verdict(static_result)
    if trusted_yara is not None:
        level = trusted_yara.get("threat_level")
        if level:
            lines.append(f"YARA verdict: {level}")
    else:
        levels = sorted(set(_YARA_LEVEL.findall(text)))
        if levels:
            lines.append(f"YARA verdict: {', '.join(levels)}")

    # An embedded endpoint is a fact, not a verdict: a legitimate update
    # checker or C2 beacon both produce it, and only the sandbox run
    # reveals which one it is. Tell the user so the detonation has
    # context, without turning the endpoint into a malicious finding.
    endpoints = sorted(set(re.findall(IOC_ENDPOINT_PATTERN, text)))
    if endpoints:
        shown = "; ".join(endpoints[:3])
        if len(endpoints) > 3:
            shown += f" ... ({len(endpoints)} total)"
        lines.append(f"Embedded endpoint(s): {shown}")
    if trusted_yara is not None:
        if trusted_yara.get("is_malicious"):
            rule_count = len(trusted_yara.get("matched_rules") or [])
            lines.append(f"YARA flagged this file ({rule_count} rule(s))")
    else:
        flagged = len(_YARA_MALICIOUS.findall(text))
        if flagged:
            lines.append(f"Sections flagged by YARA: {flagged}")

    # A document execution indicator is a hard, verdict-moving fact; name the
    # indicators so the AI brief states why the document was flagged.
    document = _trusted_document_verdict(static_result)
    if document is not None and document.get("is_malicious"):
        found = ", ".join(document.get("indicators") or []) or "execution indicator"
        lines.append(f"Document carries execution indicators: {found}")

    # Unverified indicator strings from a static binary are mostly noise, so
    # the model only ever sees them when the scanners actually flagged the
    # file - otherwise it happily invents "will connect to <noise address>".
    flagged = bool(required and required.startswith("I suggest"))
    if flagged:
        limits = {
            "ips": 3,
            "domains": 2,
            "urls": 2,
            "ports": 3,
            "commands": 2,
            "file_paths": 3,
            "apis": 2,
            "dlls": 2,
        }
        indicators = []
        for field, limit in limits.items():
            values = _ioc_values(text, field, limit)
            if values:
                indicators.append(f"{field}: {', '.join(values)}")
        lines.append(
            "Possible indicators (unverified, found in the file): "
            + ("; ".join(indicators) if indicators else "none")
        )
    else:
        lines.append(
            "Possible indicators: ignored (only background noise; nothing flagged)"
        )
    if required:
        lines.append(f"Required verdict: {required}")
    return "\n".join(lines)


def osint_statement(osint_result) -> str | None:
    """
    Turn the VirusTotal result into one evidence-carrying verdict fact.

    With ``ai=True`` the engine's OSINT stage returns
    ``[stats_dict, file_type, suggested_label, top_category]``. This
    builds the sentence the verdict layers can quote as a fact — the
    detection count, not a datasource-speak dict dump — or None when
    no engine flagged the file.

    Args:
        osint_result: The OSINT stage result.

    Returns:
        str | None: "VirusTotal flagged this file as malicious (20 of
            64 engines detected it; suggested label: ...)" or None.

    """
    if (
        not isinstance(osint_result, list)
        or len(osint_result) < 4
        or not isinstance(osint_result[0], dict)
    ):
        return None

    def _count(key: str) -> int:
        """
        Read one detection count from the stats dict, defaulting to 0.
        """
        try:
            return int(osint_result[0].get(key, 0))
        except (TypeError, ValueError):
            return 0

    malicious, suspicious = _count("malicious"), _count("suspicious")
    if malicious + suspicious <= 0:
        return None
    total = sum(_count(key) for key in osint_result[0])
    parts = [
        f"VirusTotal flagged this file as malicious "
        f"({malicious} of {total} engines detected it",
    ]
    label = str(osint_result[2] or "").strip()
    category = str(osint_result[3] or "").strip()
    if label and label.lower() != "unknown":
        parts.append(f"; suggested label: {label}")
    if category and category.lower() != "unknown":
        parts.append(f"; category: {category}")
    parts.append(")")
    return "".join(parts)


def static_summary(result) -> tuple[int, list[str]]:
    """
    Count static findings and keep their panel titles for the cache view.

    Args:
        result: The static analysis result.

    Returns:
        tuple[int, list[str]]: The finding count and the panel titles.

    """
    if isinstance(result, list):
        titles = []
        for entry in result:
            if not isinstance(entry, list) or not entry:
                continue
            title = str(entry[0]).split("\n", 1)[0]
            if title in OS_ENTRY_TITLES:
                continue
            titles.append(title)
        return len(titles), titles
    if isinstance(result, str) and result.strip():
        line = result.strip().split("\n", 1)[0]
        return 1, [line]
    return 0, []


def display_static_finding(text: str) -> str:
    """
    Collapse an indicator block that is obviously decoding noise.

    A static binary - especially a large one - makes the brute-force
    decoders spit out thousands of "IP addresses" and "domains" that are
    just random bytes. Two noise shapes are collapsed:

    * symbol and debug sections (.strtab, .debug_line, ...) whose
      "structures" are ASCII strings, whatever their volume - a small
      debug section slips under the IP threshold and still leaks fake
      sockaddrs;
    * any section holding more than ``IOC_FP_IP_THRESHOLD`` distinct IPs,
      the whole ``IOCResult(...)`` is a false positive and replaced by a
      one-line count instead of flooding the terminal.

    Args:
        text (str): One static finding.

    Returns:
        str: The finding, either unchanged or with the indicators collapsed.

    """
    if any(prefix in text.split("\n", 1)[0] for prefix in IOC_NOISE_SECTION_PREFIXES):
        return _collapse_indicators(text)
    ips = re.search(r"\bips=\[([^\]]*)\]", text)
    if ips is None or _count_items(ips.group(1)) <= IOC_FP_IP_THRESHOLD:
        return text
    return _collapse_indicators(text)


# Markers about the run itself, not about what the sample did. A user
# stopping a run or a lost tracer appends one of these; treating them as
# behaviour findings turned a harmless "monitoring lost" stop into a
# "flagged by scanners" verdict with fabricated AI prose.
INCONCLUSIVE_REASONS = (
    "monitoring lost",
    "verdict is inconclusive",
)


def sandbox_inconclusive(output: str | None) -> bool:
    """
    Tell whether a run ended because monitoring was lost, not by behaviour.

    The inconclusive state is read only from the sandbox's own trusted
    kill-marker line (the runtime appends "[sandbox] signal: monitoring
    lost ..." when it loses the tracer). It must never be read from a
    sample-printed line: a sample that printed "monitoring lost" could
    otherwise force an inconclusive verdict and mask its own behaviour
    findings (finding #10). Sample-forged marker lines are already stripped
    before the real one is appended, so only the trusted line survives here.

    Args:
        output (str | None): The captured sandbox output.

    Returns:
        bool: True when the trusted marker reports an inconclusive run.

    """
    for line in str(output or "").splitlines():
        if line.startswith(KILL_MARKER):
            reason = line.split(":", 1)[1].lower()
            if any(marker in reason for marker in INCONCLUSIVE_REASONS):
                return True
    return False


def sandbox_evidence(output: str | None) -> list[str]:
    """
    Turn what the sample did inside the sandbox into plain-language findings.

    Findings come from the sandbox's kill markers only. Reasons are
    written by the runtime monitors from tables over actual behaviour
    (syscall traces, honeypot decoys), so a captured output line the
    sample chose to print can never itself become a finding — a claim
    in the output stream is exactly the thing a sample can fake.

    Inconclusive markers (a lost tracer or a user stop) are not behaviour
    and are excluded from findings; callers use :func:`sandbox_inconclusive`
    to report that case without flagging the file as malicious.

    Args:
        output (str | None): The captured sandbox output.

    Returns:
        list[str]: One sentence per distinct behaviour that was seen.

    """
    findings: list[str] = []
    for line in str(output or "").splitlines():
        if line.startswith(KILL_MARKER):
            reason = line.split(":", 1)[1].strip()
            if (
                reason
                and reason not in findings
                and not any(marker in reason.lower() for marker in INCONCLUSIVE_REASONS)
            ):
                findings.append(reason)
    return findings


def _collapse_indicators(text: str) -> str:
    """
    Replace an ``IOCResult(...)`` block with a one-line count summary.
    """
    start = text.find("IOCResult(")
    if start == -1:
        return text
    end = _matching_paren(text, start + len("IOCResult"))
    if end == -1:
        return text

    counts = {
        name: _count_items(body) for name, body in _IOC_FIELD.findall(text[start:end])
    }
    summary = (
        "IOCResult(suppressed: "
        f"{counts.get('ips', 0)} IPs, {counts.get('domains', 0)} domains, "
        f"{counts.get('ports', 0)} ports, "
        f"{counts.get('socket_structures', 0)} socket structures, "
        f"{counts.get('file_paths', 0)} paths - "
        "likely false positives from decoded bytes)"
    )
    return text[:start] + summary + text[end:]


def _count_items(body: str) -> int:
    """
    Number of quoted values (falling back to bare integers) in a list body.
    """
    quoted = re.findall(r"'([^']*)'", body)
    return len(quoted) if quoted else len(re.findall(r"\b\d+\b", body))


def _matching_paren(text: str, start: int) -> int:
    """
    Index just past the ``)`` matching the ``(`` at ``start`` (-1 if none).
    """
    depth = 0
    quote = ""
    i = start
    while i < len(text):
        ch = text[i]
        # A backslash escapes the next character whether or not we are
        # inside a quote. Handling it only inside quotes let a stray \'
        # open a phantom quote and desynchronise the tracker, so the real
        # closing ')' was never found (the finding stayed unsuppressed).
        if ch == "\\":
            i += 2
            continue
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _ioc_values(text: str, field: str, limit: int = 5) -> list[str]:
    """
    Collect up to ``limit`` distinct values of one indicator field.
    """
    values: list[str] = []
    for name, body in _IOC_FIELD.findall(text):
        if name != field:
            continue
        for item in re.findall(r"'([^']+)'|(\d+)", body):
            value = item[0] or item[1]
            if value and value not in values:
                values.append(value)
            if len(values) >= limit:
                return values
    return values


def _one_line(text: str | None, limit: int | None = None) -> str | None:
    """
    Keep a stage verdict on one short line.
    """
    if limit is None:
        limit = IOC_SHORT_VERDICT_LINE_LIMIT
    if not text:
        return text
    flat = " ".join(str(text).split())
    if len(flat) > limit:
        flat = flat[:limit].rsplit(" ", 1)[0].rstrip(",;:- ") + " ..."
    return flat


def _join_behaviour(findings: list[str]) -> str:
    """
    Turn ['tried to X', 'installed Y'] into 'tried to X and installed Y'.
    """
    if len(findings) == 1:
        return findings[0]
    return ", ".join(findings[:-1]) + " and " + findings[-1]
