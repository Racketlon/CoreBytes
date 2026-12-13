"""
Shared verdict styling for the desktop views.

The CLI paints a red panel for a refused file and a green one for a clean
file. The GUI uses the same meaning in QLabel styles and in the HTML shown
by the report panes, so a verdict reads the same on both platforms.
"""

import ast
import html
import re

from PySide6.QtGui import QTextDocument, QTextDocumentFragment

from corebytes.cli.verdict import display_static_finding
from corebytes.config.constants import (
    STATIC_DOCUMENT_MARKER_KEY,
    STATIC_YARA_MARKER_KEY,
)
from corebytes.config.configs import (
    GUI_COLOR_DANGER,
    GUI_COLOR_SAFE,
    GUI_COLOR_WARN,
)

_SUPPRESSED_RE = re.compile(r"IOCResult\(suppressed:\s*([^)]*)\)")
# Finding titles look like "High entropy section: .text:" or
# "Sections with structures: symtab:" - the section name is the useful bit.
_SECTION_TITLE_RE = re.compile(
    r"^(?P<prefix>.*?\bsections?\s*:)\s*(?P<section>[^\s:]+):?\s*$",
    re.IGNORECASE,
)


def _title_html(title: str) -> str:
    """
    Render a finding title, highlighting a section name when present.

    Args:
        title (str): The raw first line of a static finding.

    Returns:
        str: Escaped HTML with the section name in a distinct bold font
        colour (no highlight background) so .plt / symtab / .text stand out
        without looking like a mouse selection.

    """
    match = _SECTION_TITLE_RE.match(title)
    if not match:
        return f"<b>{html.escape(title)}</b>"
    prefix = html.escape(match.group("prefix").rstrip())
    section = html.escape(match.group("section"))
    return f"<b>{prefix}</b> " f"<b><span style='color:#5b9dd9;'>{section}</span></b>"


def markdown_fragment(text: str) -> QTextDocumentFragment:
    """
    Render an AI answer's markdown as a Qt rich-text fragment.

    Qt's own markdown parser handles the bold, bullet lists and headings the
    local model produces. A fragment (rather than ``QTextBrowser.setMarkdown``)
    is used so inserting one answer never wipes the conversation history.

    Args:
        text (str): Markdown-formatted answer from the model.

    Returns:
        QTextDocumentFragment: Rich text ready for ``QTextCursor.insertFragment``.

    """
    document = QTextDocument()
    document.setMarkdown(text)
    return QTextDocumentFragment(document)


def is_flagged(verdict: str) -> bool:
    """
    Tell whether a verdict refuses the file.

    Args:
        verdict (str): The verdict sentence.

    Returns:
        bool: True when the file was flagged or stopped by policy.

    """
    return "suggest not to run" in str(verdict).lower()


def verdict_color(verdict: str) -> str:
    """
    Return the colour belonging to a verdict.

    Args:
        verdict (str): The verdict sentence.

    Returns:
        str: A CSS colour string.

    """
    if is_flagged(verdict):
        return GUI_COLOR_DANGER
    if "may run" in str(verdict).lower():
        return GUI_COLOR_SAFE
    return GUI_COLOR_WARN


def status_color(status: str) -> str:
    """
    Colour for an instance status cell.

    Args:
        status (str): running, stopped, timedout, completed or failed.

    Returns:
        str: A CSS colour string.

    """
    if status in ("stopped", "timedout", "failed", "lost"):
        return GUI_COLOR_DANGER
    if status == "running":
        return GUI_COLOR_WARN
    return GUI_COLOR_SAFE


def verdict_html(verdict: str, body: str) -> str:
    """
    Wrap a verdict and its explanation in a coloured panel.

    Args:
        verdict (str): The verdict sentence.
        body (str): The plain-text explanation below it.

    Returns:
        str: HTML ready for a QTextBrowser.

    """
    color = verdict_color(verdict)
    return (
        f'<div style="border:1px solid {color}; border-radius:6px; '
        f'padding:8px; margin-bottom:10px;">'
        f'<span style="color:{color}; font-weight:bold; font-size:12pt;">'
        f"{html.escape(str(verdict))}</span></div>"
        f"<div>{html.escape(str(body)).replace(chr(10), '<br>')}</div>"
    )


def _quoted(raw: str) -> list[str]:
    """
    Pull quoted strings and bare numbers out of a repr-style list.
    """
    values = [
        value
        for pair in re.findall(r"'([^']*)'|\"([^\"]*)\"", raw)
        for value in pair
        if value
    ]
    values += re.findall(r"(?<![\w.])\d+(?![\w.])", raw)
    return values


def _finding_text(item) -> str:
    """
    Normalise one ``report.static`` entry into its raw finding string.

    The analyser stores each finding as a one-element list. ``str(item)``
    yields a Python repr of that list, and when the inner string contains a
    double quote the repr switches to single quotes with escaped ``\\'`` and
    doubled backslashes. That shape defeated the IOC collapse and left a
    stray leading apostrophe in the rendered title. literal_eval recovers
    the original string safely (no code execution).

    Args:
        item: One entry of ``report.static``.

    Returns:
        str: The finding text with real newlines.

    """
    text = str(item)
    try:
        parsed = ast.literal_eval(text)
        if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], str):
            text = parsed[0]
    except (ValueError, SyntaxError):
        pass
    return text.replace("\\n", "\n")


def _has_suppressed_iocs(item) -> bool:
    """
    Tell whether the CLI would collapse this finding's indicators as noise.

    Args:
        item: One entry of ``report.static``.

    Returns:
        bool: True when at least one IOCResult block is a false positive.

    """
    if _is_trusted_marker(item):
        return False
    text = _finding_text(item)
    return display_static_finding(text) != text


def _is_yara_marker(item) -> bool:
    """Tell whether a ``report.static`` entry is the trusted YARA marker."""
    return isinstance(item, dict) and STATIC_YARA_MARKER_KEY in item


def _is_trusted_marker(item) -> bool:
    """
    Tell whether a ``report.static`` entry is a trusted verdict marker (YARA or
    document). These dict elements carry no displayable text of their own - the
    verdict reads them, and they must not be rendered as a raw finding card.
    """
    return isinstance(item, dict) and (
        STATIC_YARA_MARKER_KEY in item or STATIC_DOCUMENT_MARKER_KEY in item
    )


def static_finding_html(
    item,
    show_false_positives: bool = False,
    label_color: str = "palette(text)",
    trusted_yara: dict | None = None,
) -> str:
    """
    Turn one raw static-analysis string into a compact, readable card.

    The analyser returns Python repr strings with huge IoC lists; showing them
    verbatim buried the actual finding. This extracts the section, YARA
    verdict, decoders and grouped indicators with counts. By default the same
    false-positive suppression the CLI applies is used: a decoded-bytes IOC
    block is replaced by a short count. Pass ``show_false_positives=True`` to
    reveal every raw indicator.

    When ``trusted_yara`` is given (``report_html`` passes the engine's trusted
    YARA marker), the YARA level / malicious / matched-rules rows come from it
    rather than from a regex over the per-section text, so a crafted section
    name or decoded string cannot forge or hide the match (finding #19). The
    marker entry itself renders no card.

    Args:
        item: One entry of ``report.static``.
        show_false_positives (bool): Reveal indicators the CLI suppresses.

    Returns:
        str: HTML fragment.

    """
    # A trusted marker entry (YARA or document) carries no displayable text of
    # its own; its data is rendered on the section cards / read by the verdict.
    if _is_trusted_marker(item):
        return ""

    # Unwrap the list-of-strings repr before parsing so escaped quotes and
    # doubled backslashes never reach the title or the IOC collapse.
    text = _finding_text(item)
    if not show_false_positives:
        text = display_static_finding(text)
    title = text.split("\n", 1)[0].strip().strip('[]"').strip()
    decoders = re.search(r"Decoders succeeded:\s*\[([^\]]*)\]", text)

    # Prefer the engine's trusted YARA verdict; only parse the per-section
    # text when no trusted marker was supplied (the standalone unit path).
    if trusted_yara is not None:
        level = trusted_yara.get("threat_level")
        has_malicious = True
        is_malicious = bool(trusted_yara.get("is_malicious"))
        rule_names = [str(name) for name in (trusted_yara.get("matched_rules") or [])]
    else:
        threat = re.search(r"'threat_level':\s*'([^']+)'", text)
        rules = re.search(r"'matched_rules':\s*\[([^\]]*)\]", text)
        malicious = re.search(r"'is_malicious':\s*(True|False)", text)
        level = threat.group(1) if threat else None
        has_malicious = malicious is not None
        is_malicious = bool(malicious and malicious.group(1) == "True")
        rule_names = _quoted(rules.group(1)) if rules else []

    rows: list[tuple[str, str, str | None]] = []
    if level:
        rows.append(
            (
                "YARA level",
                html.escape(level),
                GUI_COLOR_SAFE if level == "CLEAN" else GUI_COLOR_DANGER,
            )
        )
    if has_malicious:
        rows.append(
            (
                "malicious",
                "yes" if is_malicious else "no",
                GUI_COLOR_DANGER if is_malicious else GUI_COLOR_SAFE,
            )
        )
    if rule_names:
        rows.append(("matched rules", html.escape(", ".join(rule_names)), None))
    if decoders:
        names = _quoted(decoders.group(1))
        if names:
            rows.append(("decoders", html.escape(", ".join(names)), None))
    suppressed = _SUPPRESSED_RE.search(text)
    if suppressed:
        rows.append(
            (
                "false positives",
                "suppressed: " + html.escape(suppressed.group(1).strip()),
                GUI_COLOR_WARN,
            )
        )
    for name, raw in re.findall(r"(\w+)=\[([^\]]*)\]", text):
        values = _quoted(raw)
        if values:
            rows.append(
                (
                    html.escape(name),
                    ", ".join(html.escape(value) for value in values),
                    None,
                )
            )

    # Qt rich text honours <b> reliably but ignores font-weight on <td>,
    # which is why the labels used to render in plain black text.
    body = "".join(
        f"<tr><td style='padding:2px 10px 2px 0; white-space:nowrap;'>"
        f"<b><span style='color:{label_color};'>{html.escape(label)}:</span></b></td>"
        f"<td style='padding:2px 0; font-family:monospace; white-space:pre-wrap; "
        f"word-wrap:break-word;{f' color:{color};' if color else ''}'>{value}</td></tr>"
        for label, value, color in rows
    )
    return (
        "<div style='border:1px solid palette(mid); border-radius:4px; "
        "padding:8px; margin:6px 0;'>"
        f"<div style='margin-bottom:5px;'>{_title_html(title)}</div>"
        f"<table style='border-collapse:collapse; width:100%;'>{body}</table>"
        "</div>"
    )


def _key_value_rows(
    rows: list[tuple[str, str]], label_color: str = "palette(text)"
) -> str:
    """
    Render label/value pairs the same way as the Static findings table.
    """
    return "".join(
        f"<tr><td style='padding:2px 10px 2px 0; white-space:nowrap;'>"
        f"<b><span style='color:{label_color};'>{html.escape(label)}:</span></b></td>"
        f"<td style='padding:2px 0; font-family:monospace; white-space:pre-wrap; "
        f"word-wrap:break-word;'>{html.escape(value)}</td></tr>"
        for label, value in rows
    )


def _signature_html(signature, label_color: str = "palette(text)") -> str:
    """
    Render one Hybrid Analysis signature dict as a compact card.
    """
    if not isinstance(signature, dict):
        return (
            "<div style='padding:2px 0; font-family:monospace;'>"
            f"{html.escape(str(signature))}</div>"
        )
    preferred = (
        "name",
        "threat_level_human",
        "category",
        "description",
        "identifier",
        "attck_id",
        "capec_id",
    )
    rows = [
        (key, str(signature[key]))
        for key in preferred
        if key in signature and signature[key] is not None
    ]
    title = str(signature.get("name") or signature.get("identifier") or "Signature")
    color = (
        GUI_COLOR_DANGER
        if str(signature.get("threat_level_human", "")).lower()
        in (
            "malicious",
            "suspicious",
        )
        else None
    )
    return (
        "<div style='border:1px solid palette(mid); border-radius:4px; "
        "padding:6px; margin:6px 0;'>"
        f"<div style='margin-bottom:4px;'><b style='color:{color or 'palette(text)'};'>"
        f"{html.escape(title)}</b></div>"
        f"<table style='border-collapse:collapse; width:100%;'>"
        f"{_key_value_rows(rows, label_color)}</table></div>"
    )


def dynamic_finding_html(item, label_color: str = "palette(text)") -> str:
    """
    Turn one cloud-sandbox result string into a readable, structured card.

    The engine returns a single string with one ``Key: value`` per line and
    a trailing ``Signatures: [...]`` repr list. Rendering that verbatim was
    an unreadable one-liner; this lays out the summary as a table and every
    signature as its own card, the same way static findings are presented.

    Args:
        item: One entry of ``report.dynamic``.

    Returns:
        str: HTML fragment.

    """
    text = str(item).replace("\\n", "\n")
    rows: list[tuple[str, str]] = []
    signatures_html = ""
    for line in text.splitlines():
        if line.startswith("Signatures:"):
            raw = line.split(":", 1)[1].strip()
            try:
                signatures = ast.literal_eval(raw)
            except (ValueError, SyntaxError):
                signatures = None
            if isinstance(signatures, list):
                signatures_html = "".join(
                    _signature_html(sig, label_color) for sig in signatures
                )
                continue
        match = re.match(r"^([^:]+):\s*(.*)$", line)
        if match:
            rows.append((match.group(1).strip(), match.group(2).strip()))
        elif line.strip():
            rows.append(("Result", line.strip()))
    body = f"<table style='border-collapse:collapse; width:100%;'>{_key_value_rows(rows, label_color)}</table>"
    return (
        "<div style='border:1px solid palette(mid); border-radius:4px; "
        "padding:8px; margin:6px 0;'>"
        f"{body}{signatures_html}</div>"
    )


def _section(title: str, body: str, color: str | None = None) -> str:
    """
    Render one titled report section.
    """
    style = f" color:{color};" if color else ""
    return (
        f'<h3 style="margin:12px 0 4px 0;{style}">{html.escape(title)}</h3>'
        f"<div>{body}</div>"
    )


def report_html(
    report, show_false_positives: bool = False, label_color: str = "palette(text)"
) -> str:
    """
    Render a full analysis report as styled HTML.

    Args:
        report (AnalysisReport): The result to present.
        show_false_positives (bool): Reveal indicator blocks the CLI
            suppresses as decoding noise.

    Returns:
        str: HTML with a coloured verdict banner and clear sections.

    """
    parts = [
        "<h2>CoreBytes analysis report</h2>",
        f"<p><b>File:</b> {html.escape(str(report.path))}<br>"
        f"<b>Target OS:</b> {html.escape(str(report.detected_os))}</p>",
    ]
    color = verdict_color(report.verdict)
    parts.append(
        f'<div style="border-left:5px solid {color}; background:rgba(127,127,127,0.12); '
        f'padding:8px; margin:8px 0;">'
        f'<span style="color:{color}; font-weight:bold; font-size:13pt;">'
        f"{html.escape(str(report.verdict))}</span></div>"
    )
    parts.append(
        _section("AI overview", html.escape(str(report.ai)).replace("\n", "<br>"))
    )

    suppressed = sum(1 for item in report.static if _has_suppressed_iocs(item))
    note = ""
    if suppressed and not show_false_positives:
        note = (
            f"<div style='margin:4px 0; color:{GUI_COLOR_WARN};'>"
            f"{suppressed} indicator block(s) suppressed as likely false "
            "positives (same rule as the CLI). Use "
            "<b>Show false positives</b> to reveal them.</div>"
        )
    trusted_yara = next(
        (
            item[STATIC_YARA_MARKER_KEY]
            for item in report.static
            if _is_yara_marker(item) and isinstance(item[STATIC_YARA_MARKER_KEY], dict)
        ),
        None,
    )
    static = (
        note
        + "".join(
            static_finding_html(item, show_false_positives, label_color, trusted_yara)
            for item in report.static
        )
        or "<i>No static findings.</i>"
    )
    parts.append(_section("Static findings", static))

    parts.append(
        _section(
            "Reputation",
            f"<pre style='white-space:pre-wrap;'>{html.escape(str(report.osint))}</pre>",
        )
    )
    dynamic_data = report.dynamic or []
    if isinstance(dynamic_data, str):
        dynamic_data = [dynamic_data]
    dynamic = (
        "".join(dynamic_finding_html(item, label_color) for item in dynamic_data)
        or "<i>No cloud sandbox result.</i>"
    )
    parts.append(_section("Cloud sandbox", dynamic))

    sandbox = report.sandbox
    if sandbox is not None:
        rows = [
            ("Backend", sandbox.backend),
            ("Exit code", sandbox.exit_code),
            ("Stopped by policy", sandbox.stopped),
            ("Timed out", sandbox.timed_out),
            ("Duration", f"{sandbox.duration_seconds}s"),
            ("Honeypots planted", sandbox.honeypots_planted),
        ]
        table = (
            "<table cellpadding='4' cellspacing='0'>"
            + "".join(
                f"<tr><td><b>{html.escape(str(key))}</b></td><td>{html.escape(str(value))}</td></tr>"
                for key, value in rows
            )
            + "</table>"
        )
        parts.append(_section("Local sandbox", table))

    if report.findings:
        findings = "".join(
            f"<li style='color:{GUI_COLOR_DANGER};'>{html.escape(str(item))}</li>"
            for item in report.findings
        )
        parts.append(_section("Behaviour / stop reason", f"<ul>{findings}</ul>"))

    if sandbox is not None:
        trace = html.escape(sandbox.trace or "(no trace)")
        parts.append(
            _section(
                "Trace tail",
                f"<pre style='white-space:pre-wrap; font-size:8pt;'>{trace}</pre>",
            )
        )
    return "".join(parts)
