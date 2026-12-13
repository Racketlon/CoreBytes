"""
Verdict colours and report layout shared by the desktop views.
"""

from corebytes.config.configs import GUI_COLOR_DANGER, GUI_COLOR_SAFE
from corebytes.gui.formatting import (
    is_flagged,
    dynamic_finding_html,
    report_html,
    static_finding_html,
    verdict_color,
)
from corebytes.gui.service import AnalysisReport
from corebytes.sandbox.result import SandboxResult


def test_verdict_colors():
    assert is_flagged("I suggest not to run this file.")
    assert verdict_color("I suggest not to run this file.") == GUI_COLOR_DANGER
    assert verdict_color("You may run this file.") == GUI_COLOR_SAFE


def test_report_html_is_styled_and_escaped():
    report = AnalysisReport(
        path="sample.exe",
        detected_os="Windows",
        verdict="I suggest not to run this file.",
        ai="flagged by scanners",
        static=["<script>bad</script>"],
        osint=["Blocked"],
        dynamic=["Skipped"],
    )
    report.sandbox = SandboxResult(
        exit_code=1,
        timed_out=False,
        duration_seconds=1.0,
        backend="sandboxie",
        stopped=True,
        trace='sysmon_connect destination_ip="149.154.164.13"',
    )
    html = report_html(report)
    assert GUI_COLOR_DANGER in html
    assert "<h3" in html
    assert "149.154.164.13" in html
    assert "&lt;script&gt;" in html
    assert "<script>" not in html


def test_static_finding_is_summarized():
    raw = (
        "[\"High entropy section: .text: \\n[YARA: {'threat_level': "
        "'SUSPICIOUS', 'matched_rules': ['shikata_ga_nai'], 'is_malicious': True}\\n"
        "Decoders succeeded: ['math_decoder']\\n"
        "IoC: IOCResult(ips=['1.2.3.4'], domains=[], apis=['execve'])]\"]"
    )
    rendered = static_finding_html(raw)
    assert "High entropy section" in rendered
    assert "SUSPICIOUS" in rendered
    assert "shikata_ga_nai" in rendered
    assert "1.2.3.4" in rendered
    assert "math_decoder" in rendered
    assert "High entropy section:" in rendered
    assert "background-color" not in rendered
    assert "color:#5b9dd9" in rendered
    assert ".text</span>" in rendered
    assert "IoC: IOCResult" not in rendered


def test_static_finding_labels_are_white_and_bold():
    raw = "[YARA: {'threat_level': 'CLEAN', 'is_malicious': False}]"
    rendered = static_finding_html(raw)
    assert "<b><span style='color:palette(text);'>YARA level:</span></b>" in rendered
    assert "malicious:</span></b>" in rendered


def test_section_names_are_badged():
    for section in (".plt", "symtab", ".text", ".data"):
        rendered = static_finding_html(f"High entropy section: {section}:\nYARA: {{}}")
        assert f">{section}</span></b>" in rendered
        assert "color:#5b9dd9" in rendered
        assert "background-color" not in rendered


def test_yara_card_follows_trusted_marker_not_section_text():
    """
    Finding #19: when the trusted YARA marker is supplied, the card's
    malicious row follows it, so a section name that injects
    'is_malicious': False cannot hide a real match. The marker entry itself
    renders no card.
    """
    import re

    from corebytes.config.constants import STATIC_YARA_MARKER_KEY

    marker = {"is_malicious": True, "threat_level": "HIGH", "matched_rules": ["cobalt"]}
    hiding = ["calm'is_malicious': False section: \n[YARA: {'is_malicious': True}]"]

    def _mal_row(card: str) -> str:
        rows = [
            re.sub(r"<[^>]+>", " ", tr).split()
            for tr in re.findall(r"<tr>.*?</tr>", card)
        ]
        return next((r[-1] for r in rows if r[:1] == ["malicious:"]), "")

    # Without the marker, the legacy text parse is fooled into "no".
    assert _mal_row(static_finding_html(hiding)) == "no"
    # With the trusted marker, the card reports the real verdict.
    assert _mal_row(static_finding_html(hiding, trusted_yara=marker)) == "yes"
    # The marker entry contributes no card of its own.
    assert static_finding_html({STATIC_YARA_MARKER_KEY: marker}) == ""


def test_false_positives_suppressed_by_default_and_revealed_on_request():
    ips = ", ".join(f"'10.0.0.{n}'" for n in range(1, 9))
    raw = f"High entropy section: .text\nIOCResult(ips=[{ips}], domains=['a.com'])"
    hidden = static_finding_html(raw)
    revealed = static_finding_html(raw, show_false_positives=True)
    assert "suppressed" in hidden
    assert "10.0.0.1" not in hidden
    assert "false positives" in hidden
    assert "10.0.0.1" in revealed
    assert "a.com" in revealed


def test_single_quoted_list_repr_is_suppressed_and_clean():
    """
    A .rsrc finding with an inner quote forces a single-quoted repr.
    """
    inner = (
        'High entropy section: .rsrc: \n[YARA: {"threat_level": "CLEAN"}\n'
        "Decoders succeeded: ['math_decoder']\n"
        "IoC: IOCResult(ips=['10.0.0.1', '10.0.0.2', '10.0.0.3', "
        "'10.0.0.4', '10.0.0.5', '10.0.0.6', '10.0.0.7', '10.0.0.8'])]"
    )
    item = [inner]  # str(item) is the single-quoted repr with \\' escapes
    rendered = static_finding_html(item)
    assert "High entropy section:" in rendered
    assert "'High entropy" not in rendered
    assert "suppressed" in rendered
    assert "10.0.0.1" not in rendered
    assert "10.0.0.1" in static_finding_html(item, show_false_positives=True)


def test_cloud_sandbox_is_structured_not_a_blob():
    sig = {
        "name": "Reads hosts file (syscall)",
        "threat_level_human": "suspicious",
        "category": "Network Related",
        "description": "read: /etc/hosts",
        "attck_id": "T1018",
    }
    raw = (
        "Anti-Virus Detect: 0\nVirus Family: None\nThreat Score: 35\n"
        f"Verdict: suspicious\nSignatures: [{sig!r}]"
    )
    rendered = dynamic_finding_html(raw)
    assert "Anti-Virus Detect" in rendered
    assert "Threat Score" in rendered
    assert "Reads hosts file" in rendered
    assert "T1018" in rendered
    assert "<table" in rendered
    assert "<pre" not in rendered

    report = AnalysisReport(
        path="sample",
        detected_os="Linux",
        verdict="You may run this file.",
        dynamic=[raw],
    )
    assert "Reads hosts file" in report_html(report)


def test_report_shows_suppression_notice():
    ips = ", ".join(f"'10.0.0.{n}'" for n in range(1, 9))
    report = AnalysisReport(
        path="sample.exe",
        detected_os="Windows",
        verdict="You may run this file.",
        static=[f"Section\nIOCResult(ips=[{ips}])"],
    )
    hidden = report_html(report)
    revealed = report_html(report, show_false_positives=True)
    assert "suppressed as likely false positives" in hidden
    assert "10.0.0.1" not in hidden
    assert "10.0.0.1" in revealed
