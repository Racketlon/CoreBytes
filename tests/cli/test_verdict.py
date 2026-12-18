"""
Tests for the CLI verdict module.
This module holds the rules that decide whether a file may be run and that
keep the AI from softening that decision. The rules are pure functions over
stage results, so they are tested without touching a sandbox or a model.
"""

from pathlib import Path

from corebytes.cli.verdict import (
    _count_items,
    _ioc_values,
    _join_behaviour,
    _one_line,
    apply_required_verdict,
    brief_for_short,
    display_static_finding,
    osint_statement,
    required_verdict,
    sandbox_evidence,
    sandbox_inconclusive,
    static_summary,
    summary_line,
    wanted_stages,
)
from corebytes.config.configs import AI_DISCLAIMER


def _args(**overrides):
    """
    Build a minimal parsed-args object for the tests.
    """
    base = {"no_vt": False, "no_ha": False}
    base.update(overrides)
    return type("Args", (), base)()


class TestWantedStages:
    """
    Tests for wanted_stages.
    """

    def test_all_stages_when_nothing_skipped(self):
        """
        With no flags the cache must cover static, osint and dynamic.
        """
        assert wanted_stages(_args()) == {"static", "osint", "dynamic"}

    def test_static_only_when_both_skipped(self):
        """
        Skipping the network stages leaves only static analysis.
        """
        assert wanted_stages(_args(no_vt=True, no_ha=True)) == {"static"}

    def test_no_vt_leaves_dynamic(self):
        """
        Skipping VirusTotal still requires dynamic analysis.
        """
        assert wanted_stages(_args(no_vt=True)) == {"static", "dynamic"}


class TestSummaryLine:
    """
    Tests for summary_line.
    """

    def test_none(self):
        """
        No result yields no line.
        """
        assert summary_line(None) is None

    def test_empty_list(self):
        """
        An empty stage result yields no line.
        """
        assert summary_line([]) is None

    def test_list_uses_first_entry(self):
        """
        A list result is summarised by its first entry.
        """
        assert summary_line(["Clean", "extra"]) == "Clean"

    def test_string_is_returned(self):
        """
        A plain string result is returned as-is.
        """
        assert summary_line("Done") == "Done"


class TestRequiredVerdict:
    """
    Tests for required_verdict.
    """

    def test_nothing_found_allows_run(self):
        """
        No hard signal means the file may be run.
        """
        assert required_verdict(None, None, None) == "You may run this file."

    def test_virustotal_hit_blocks(self):
        """
        A VirusTotal detection forbids running the file.
        """
        verdict = required_verdict(["Malicious", "3 detections"], None, None)
        assert verdict == "I suggest not to run this file."

    def test_yara_hit_blocks(self):
        """
        A YARA malicious match forbids running the file.
        """
        static = "[['Section', \"{'is_malicious': True}\"]]"
        assert required_verdict(None, None, static) == "I suggest not to run this file."

    def test_trusted_yara_marker_overrides_injected_section_text(self):
        """
        Finding #17/#18: the verdict reads the engine's trusted YARA marker,
        not a regex over the per-section text, so a section name or decoded
        string that injects 'is_malicious': True cannot flag a clean file,
        and one that injects 'is_malicious': False cannot hide a real match.
        """
        from corebytes.config.constants import STATIC_YARA_MARKER_KEY

        clean_marker = {
            STATIC_YARA_MARKER_KEY: {
                "is_malicious": False,
                "threat_level": "CLEAN",
                "matched_rules": [],
            }
        }
        injected_fp = ["High entropy section: evil'is_malicious': True x: \n[YARA: {}]"]
        assert (
            required_verdict(None, None, [clean_marker, injected_fp])
            == "You may run this file."
        )

        mal_marker = {
            STATIC_YARA_MARKER_KEY: {
                "is_malicious": True,
                "threat_level": "HIGH",
                "matched_rules": ["cobalt"],
            }
        }
        hiding = ["Section: \n[YARA: {'is_malicious': False}]"]
        assert (
            required_verdict(None, None, [mal_marker, hiding])
            == "I suggest not to run this file."
        )

    def test_document_structural_hints_do_not_block_by_themselves(self):
        """
        §2.5: a document's structural features (an /OpenAction, embedded
        JavaScript, a /Launch, a macro) and a carried URL are hints, never a
        verdict. With a clean YARA marker and no VT/HA/sandbox hit, a very
        suspicious-looking PDF must still verdict "You may run this file" —
        only observed behaviour or network reputation yields "do not run".
        """
        from corebytes.config.constants import (
            STATIC_DOCUMENT_MARKER_KEY,
            STATIC_YARA_MARKER_KEY,
        )

        clean_marker = {
            STATIC_YARA_MARKER_KEY: {
                "is_malicious": False,
                "threat_level": "CLEAN",
                "matched_rules": [],
            }
        }
        # A document with structural hints but no execution indicator: the
        # document marker is clean, so the verdict must stay "may run".
        clean_doc_marker = {
            STATIC_DOCUMENT_MARKER_KEY: {"is_malicious": False, "indicators": []}
        }
        doc_panel = [
            "Document: PDF [structural hints - context only, not a verdict]:\n"
            "Suspicious features:\n"
            "  - /OpenAction: runs an action when the file is opened\n"
            "  - /JavaScript: embedded JavaScript\n"
            "  - /Launch: launches an external program\n"
            "IoC: IOCResult(urls=['http://evil.example/c2)'], "
            "domains=['evil.example'], ips=[], ports=[])"
        ]
        assert (
            required_verdict(None, None, [clean_marker, clean_doc_marker, doc_panel])
            == "You may run this file."
        )

    def test_document_execution_indicator_blocks(self):
        """
        The narrow high-confidence exception: when the document marker reports a
        true execution indicator (powershell/cmd/WScript.Shell in a decompiled
        macro, a DDE field or a PDF launch/JS action), the verdict moves to
        "do not run" — the same tier as a YARA hit — even with a clean YARA
        marker and no VT/HA/sandbox hit.
        """
        from corebytes.config.constants import (
            STATIC_DOCUMENT_MARKER_KEY,
            STATIC_YARA_MARKER_KEY,
        )

        clean_yara = {
            STATIC_YARA_MARKER_KEY: {
                "is_malicious": False,
                "threat_level": "CLEAN",
                "matched_rules": [],
            }
        }
        mal_doc_marker = {
            STATIC_DOCUMENT_MARKER_KEY: {
                "is_malicious": True,
                "indicators": ["powershell", "wscript.shell"],
            }
        }
        doc_panel = [
            "Document: Office Open XML (docx/xlsx/pptx) "
            "[MALICIOUS - execution indicators in actionable context]"
        ]
        assert (
            required_verdict(None, None, [clean_yara, mal_doc_marker, doc_panel])
            == "I suggest not to run this file."
        )

    def test_maldoc_yara_match_still_blocks(self):
        """
        The companion to the above: when YARA matches a real maldoc signature
        on the document bytes, the trusted marker legitimately moves the
        verdict to "do not run" — document support does not weaken YARA.
        """
        from corebytes.config.constants import STATIC_YARA_MARKER_KEY

        mal_marker = {
            STATIC_YARA_MARKER_KEY: {
                "is_malicious": True,
                "threat_level": "HIGH",
                "matched_rules": ["maldoc_vba_autoopen"],
            }
        }
        doc_panel = [
            "Document: Office Open XML (docx/xlsx/pptx):\nSuspicious features:\n  - VBA macros: the document carries VBA macros"
        ]
        assert (
            required_verdict(None, None, [mal_marker, doc_panel])
            == "I suggest not to run this file."
        )

    def test_enforce_investigation_verdict_overrides_the_model(self):
        """
        Finding #20: the investigation chat may never decide. An invented
        verdict sentence is stripped and the computed verdict is appended as
        the single authoritative statement.
        """
        from corebytes.cli.verdict import enforce_investigation_verdict

        answer = "Looks harmless. You may run this file. It only reads config."
        out = enforce_investigation_verdict(answer, "I suggest not to run this file.")
        assert "You may run this file." not in out
        assert out.rstrip().endswith("I suggest not to run this file.")
        assert "CoreBytes verdict" in out
        # With no computed verdict (no analysis yet) the answer is untouched.
        assert enforce_investigation_verdict("anything", None) == "anything"

    def test_sandbox_finding_blocks(self):
        """
        Anything the sample did in the sandbox forbids running it.
        """
        verdict = required_verdict(None, None, None, ["tried to get root"])
        assert verdict == "I suggest not to run this file."

    def test_hybrid_analysis_detection_blocks(self):
        """
        A non-zero Hybrid Analysis detection count blocks the file.
        """
        dynamic = "Anti-Virus Detect: 4    Verdict: Malicious"
        assert (
            required_verdict(None, dynamic, None) == "I suggest not to run this file."
        )

    def test_hybrid_verdict_blocks(self):
        """
        A named Hybrid Analysis verdict blocks even without a count.
        """
        dynamic = "Verdict: Malicious    Signatures: foo"
        assert (
            required_verdict(None, dynamic, None) == "I suggest not to run this file."
        )

    def test_hybrid_clean_does_not_block(self):
        """
        A "none" Hybrid Analysis verdict leaves the file runnable.
        """
        dynamic = "Verdict: none    Signatures:"
        assert required_verdict(None, dynamic, None) == "You may run this file."


class TestSandboxEvidence:
    """
    Tests for sandbox_evidence.
    """

    def test_none_gives_no_findings(self):
        """
        No sandbox output means no findings.
        """
        assert sandbox_evidence(None) == []

    def test_output_text_cannot_become_a_finding(self):
        """
        A printed claim is not evidence: only kill markers count.
        """
        findings = sandbox_evidence(
            "connect: Connection refused\n"
            "wrote README_RESTORE.txt\n"
            "unshare(CLONE_NEWNS) denied: operation not permitted\n"
        )
        assert findings == []

    def test_kill_markers_become_findings(self):
        """
        Every [sandbox] signal marker turns into its reason sentence.
        """
        text = (
            "[sandbox] signal: renamed files to an encrypted-looking extension\n"
            "[sandbox] signal: tried to get root or kernel access\n"
        )
        findings = sandbox_evidence(text)
        assert findings == [
            "renamed files to an encrypted-looking extension",
            "tried to get root or kernel access",
        ]

    def test_duplicate_markers_collapse(self):
        """
        Repeated behaviour is reported once.
        """
        findings = sandbox_evidence(
            "[sandbox] signal: renamed files to an encrypted-looking extension\n"
            "[sandbox] signal: renamed files to an encrypted-looking extension\n"
        )
        assert findings.count("renamed files to an encrypted-looking extension") == 1


class TestApplyRequiredVerdict:
    """
    Tests for apply_required_verdict.
    """

    def test_model_verdict_is_replaced(self):
        """
        A verdict the model invented is swapped for the scanner's one.
        """
        text = "You may run this file. It looks like a calculator."
        result = apply_required_verdict(text, "I suggest not to run this file.")
        assert "I suggest not to run this file" in result
        assert "You may run this file" not in result

    def test_always_ends_with_disclaimer(self):
        """
        The short verdict always closes with exactly one disclaimer.
        """
        result = apply_required_verdict("hello", "You may run this file.")
        assert AI_DISCLAIMER in result
        assert result.count(AI_DISCLAIMER) == 1

    def test_stopped_file_report_has_no_disclaimer(self):
        """
        A report about a stopped file needs no "run it again" advice.
        """
        result = apply_required_verdict(
            "hello",
            "I suggest not to run this file.",
            name="driver_setup",
            with_disclaimer=False,
        )
        assert AI_DISCLAIMER not in result
        assert "driver_setup" in result

    def test_short_verdict_disclaimer_flag(self):
        """
        short_verdict attaches the disclaimer only when asked.
        """
        from corebytes.ai.ai import short_verdict as cut

        assert AI_DISCLAIMER in cut("a sentence.", with_disclaimer=True)
        assert AI_DISCLAIMER not in cut("a sentence.", with_disclaimer=False)

    def test_missing_name_is_replaced_with_generic(self):
        """
        When the model forgot the file name a plain sentence is used.
        """
        result = apply_required_verdict(
            "The program was checked.", "You may run this file.", name="evil.exe"
        )
        assert "evil.exe" in result

    def test_missing_name_with_findings_describes_behaviour(self):
        """
        With findings, the repaired sentence names what the file did.
        """
        result = apply_required_verdict(
            "The program was checked.",
            "I suggest not to run this file.",
            name="evil.exe",
            findings=["tried to open a connection to the internet"],
        )
        assert "tried to open a connection to the internet" in result


class TestBriefForShort:
    """
    Tests for brief_for_short.
    """

    def _path(self, tmp_path):
        target = tmp_path / "sample.bin"
        target.write_bytes(b"0123456789")
        return target

    def test_lists_name_and_size(self, tmp_path):
        """
        The fact list always names the file and its size.
        """
        brief = brief_for_short(self._path(tmp_path), None, None, None)
        assert "File name: 'sample.bin'" in brief
        assert "File size: 10 bytes" in brief

    def test_unknown_size_when_unstattable(self):
        """
        A path that cannot be stat'd still produces a fact list.
        """
        brief = brief_for_short(Path("/no/such/file.bin"), None, None, None)
        assert "File size: unknown" in brief

    def test_dangerous_scanner_result(self, tmp_path):
        """
        A block verdict is stated for the model.
        """
        brief = brief_for_short(
            self._path(tmp_path),
            None,
            None,
            None,
            required="I suggest not to run this file.",
        )
        assert "this file is dangerous" in brief

    def test_harmless_scanner_result(self, tmp_path):
        """
        A run verdict is stated for the model.
        """
        brief = brief_for_short(
            self._path(tmp_path), None, None, None, required="You may run this file."
        )
        assert "the file looks harmless" in brief

    def test_includes_sandbox_behaviour(self, tmp_path):
        """
        Sandbox findings are passed through verbatim.
        """
        brief = brief_for_short(
            self._path(tmp_path),
            None,
            None,
            None,
            sandbox_findings=["tried to get root"],
        )
        assert "Sandbox behaviour: tried to get root" in brief

    def test_indicators_ignored_when_not_flagged(self, tmp_path):
        """
        Unverified indicators are hidden unless a scanner flagged it.
        """
        static = "IOCResult(ips=['1.1.1.1'])"
        brief = brief_for_short(self._path(tmp_path), None, None, static)
        assert "Possible indicators: ignored" in brief

    def test_indicators_shown_when_flagged(self, tmp_path):
        """
        A flagged file exposes a limited set of indicators.
        """
        static = "IOCResult(ips=['1.1.1.1', '2.2.2.2'])"
        brief = brief_for_short(
            self._path(tmp_path),
            None,
            None,
            static,
            required="I suggest not to run this file.",
        )
        assert "Possible indicators (unverified" in brief
        assert "1.1.1.1" in brief

    def test_yara_levels_and_count(self, tmp_path):
        """
        YARA threat levels and the flagged-section count are reported.
        """
        static = "[('sec', \"{'threat_level': 'HIGH', 'is_malicious': True}\")]"
        brief = brief_for_short(self._path(tmp_path), None, None, static)
        assert "YARA verdict: HIGH" in brief
        assert "Sections flagged by YARA: 1" in brief


class TestStaticSummary:
    """
    Tests for static_summary.
    """

    def test_none(self):
        """
        No static result means no findings.
        """
        assert static_summary(None) == (0, [])

    def test_string_result(self):
        """
        A string result counts as one finding titled by its first line.
        """
        count, titles = static_summary("Entropy High\nmore text")
        assert count == 1
        assert titles == ["Entropy High"]

    def test_empty_string(self):
        """
        A blank string result counts as nothing.
        """
        assert static_summary("   ") == (0, [])

    def test_list_skips_os_and_malformed_entries(self):
        """
        OS-only entries and malformed rows are not counted as findings.
        """
        result = [
            ["Windows", "PE32"],
            "not-a-list",
            [],
            ["Entropy High\nbody", "data"],
        ]
        count, titles = static_summary(result)
        assert count == 1
        assert titles == ["Entropy High"]


class TestDisplayStaticFinding:
    """
    Tests for display_static_finding.
    """

    def test_few_ips_are_left_alone(self):
        """
        A small indicator block is shown unchanged.
        """
        text = "Section\nIOCResult(ips=['1.1.1.1', '2.2.2.2'], domains=[])"
        assert display_static_finding(text) == text

    def test_many_ips_are_collapsed(self):
        """
        A large IP block is collapsed to a count.
        """
        ips = ", ".join(f"'10.0.0.{i}'" for i in range(8))
        text = f"Section\nIOCResult(ips=[{ips}], domains=['a.com'])"
        collapsed = display_static_finding(text)
        assert "suppressed" in collapsed
        assert "8 IPs" in collapsed

    def test_many_ips_without_iocresult_unchanged(self):
        """
        A bare list of IPs with no IOCResult is not rewritten.
        """
        ips = ", ".join(f"'10.0.0.{i}'" for i in range(8))
        text = f"Section\nips=[{ips}]"
        assert display_static_finding(text) == text


class TestVerdictHelpers:
    """
    Tests for the small text helpers.
    """

    def test_count_items_quoted(self):
        """
        Quoted values are counted.
        """
        assert _count_items("'a', 'b', 'c'") == 3

    def test_count_items_bare_numbers(self):
        """
        A bare integer list is counted as a fallback.
        """
        assert _count_items("1, 2, 3, 4") == 4

    def test_ioc_values_dedupes_and_limits(self):
        """
        Duplicate values are collapsed and the limit is honoured.
        """
        text = "IOCResult(ips=['a', 'a', 'b', 'c', 'd'])"
        assert _ioc_values(text, "ips", limit=3) == ["a", "b", "c"]

    def test_ioc_values_other_field(self):
        """
        A field that is absent yields nothing.
        """
        assert _ioc_values("IOCResult(ips=['a'])", "domains") == []

    def test_one_line_truncates(self):
        """
        A long verdict is cut to a single short line.
        """
        long = " ".join(["word"] * 100)
        assert _one_line(long).endswith("...")

    def test_one_line_none(self):
        """
        No text stays None.
        """
        assert _one_line(None) is None

    def test_join_behaviour_single(self):
        """
        A single finding is returned unchanged.
        """
        assert _join_behaviour(["one"]) == "one"

    def test_join_behaviour_multiple(self):
        """
        Multiple findings are joined with a final 'and'.
        """
        assert _join_behaviour(["a", "b", "c"]) == "a, b and c"


class TestNoiseSections:
    """
    Symbol and debug section findings are collapsed whatever their size.
    """

    def test_debug_section_collapses_even_below_threshold(self):
        """
        .debug_line strings leak a handful of fake sockaddrs that the IP
        threshold cannot catch, so the section name itself triggers.
        """
        text = (
            "High entropy section: .debug_line:\n"
            "IOCResult(ips=['105.109.101.46', '108.108.116.121'], "
            "socket_structures=[{'ip': '105.109.101.46', 'port': 116}])"
        )
        collapsed = display_static_finding(text)
        assert "suppressed" in collapsed

    def test_text_section_small_result_unchanged(self):
        """
        A .text finding with few IPs keeps showing its details.
        """
        text = "High entropy section: .text:\nIOCResult(ips=['1.1.1.1'], domains=[])"
        assert display_static_finding(text) == text


class TestEmbeddedEndpoints:
    """
    Embedded endpoint strings reach the user without changing the verdict.
    """

    def test_brief_carries_the_endpoint_as_a_fact(self):
        """
        The fact list for the model contains the endpoint so the overview
        can mention it, while the required verdict stays unchanged.
        """
        static = [
            [
                "High entropy section: .comment:",
                "IOCResult(urls=['tcp://192.168.56.1:13337'])",
            ]
        ]
        brief = brief_for_short(Path("sample"), None, None, static)
        assert "Embedded endpoint(s): tcp://192.168.56.1:13337" in brief

    def test_version_strings_are_not_endpoints(self):
        """
        Numbers like 1.2.3.4 without an endpoint scheme trigger nothing.
        """
        static = [["High entropy section: .text:", "version 1.2.3.4 build 500"]]
        brief = brief_for_short(Path("sample"), None, None, static)
        assert "Embedded endpoint" not in brief


class TestOsintStatement:
    """
    Tests for osint_statement.
    """

    def test_counts_become_a_fact_sentence(self):
        """
        The ai=True stats dict becomes one readable evidence fact.
        """
        stats = {"malicious": 20, "suspicious": 0, "undetected": 44, "harmless": 0}
        result = [stats, "ELF", "Trojan.Linux.Agent", "trojan"]
        sentence = osint_statement(result)
        assert sentence == (
            "VirusTotal flagged this file as malicious (20 of 64 engines "
            "detected it; suggested label: Trojan.Linux.Agent; category: trojan)"
        )

    def test_first_vt_run_without_flag(self):
        """
        A file VT has never flagged produces no statement.
        """
        assert osint_statement(["Clean"]) is None
        stats = {"malicious": 0, "suspicious": 0, "undetected": 40}
        assert osint_statement([stats, "ELF", "unknown", "unknown"]) is None
        assert osint_statement(None) is None
        # Non-numeric engine counts cannot prove a detection at all.
        assert osint_statement([{"malicious": "x"}, "ELF", "", ""]) is None


def test_required_verdict_carries_the_virustotal_fact():
    """
    The verdict sentence includes the facts, not only the advice.
    """
    stats = {"malicious": 25, "suspicious": 0, "undetected": 30}
    result = [stats, "ELF", "Trojan.Linux.Vmagent", "trojan"]
    verdict = required_verdict(result, None, None)
    assert "25 of 55 engines" in verdict
    assert "Trojan.Linux.Vmagent" in verdict
    assert verdict.endswith("I suggest not to run this file.")


def test_required_verdict_still_advises_on_plain_hits():
    """
    A non-ai OSINT result keeps the classic advice sentence.
    """
    assert (
        required_verdict(["Malicious", "3 detections"], None, None)
        == "I suggest not to run this file."
    )


def test_apply_required_never_leaves_contradicting_prose():
    """
    A flagged file loses the model's 'nothing dangerous' claim.
    """
    text = (
        "The file malicious.elf was checked and nothing dangerous was found. "
        "I suggest not to run this file."
    )
    result = apply_required_verdict(
        text,
        "VirusTotal flagged this file as malicious (20 of 64 engines). "
        "I suggest not to run this file.",
        name="malicious.elf",
    )
    assert "nothing dangerous was found" not in result
    assert "was flagged by the scanners" in result
    assert "20 of 64 engines" in result


def test_sandbox_evidence_reads_the_kill_marker():
    """
    A monitored kill keeps its reason even after the tail scrolled on.
    """
    text = (
        '9 openat(AT_FDCWD, "/lib/libnuma.so", O_RDONLY) = -1 ENOENT\n'
        "[sandbox] signal: tried to get root or kernel access\n"
        "9 brk(0x59d634ac7000) = 0x59d634ac7000\n"
        '9 openat(AT_FDCWD, "/proc", O_RDONLY|O_DIRECTORY) = 7\n'
    )
    findings = sandbox_evidence(text)
    assert "tried to get root or kernel access" in findings


def test_sandbox_evidence_marker_ignored_for_clean_runs():
    """
    A marker-free clean run still produces no findings.
    """
    assert sandbox_evidence('10 read(4, "data", 832) = 832\n') == []


def test_sandbox_note_is_not_evidence():
    """
    An annotate-only monitor's "[sandbox] note:" hint is shown but never counts
    as sandbox evidence and never makes a run inconclusive (invariant 5): only
    the trusted "[sandbox] signal:" marker moves the verdict.
    """
    text = (
        '10 read(4, "data", 832) = 832\n'
        "[sandbox] note: a plugin saw traffic to 10.0.0.5\n"
    )
    assert sandbox_evidence(text) == []
    assert sandbox_inconclusive(text) is False


def test_whitelisted_and_error_results_do_not_flag():
    """
    Clean cloud verdicts and API errors are not evidence of malice.
    """
    assert (
        required_verdict(
            ["Clean"],
            ["Anti-Virus Detect: 0\nVirus Family: None\nVerdict: whitelisted"],
            ["[YARA: {'is_malicious': False, 'threat_level': 'CLEAN'}]"],
        )
        == "You may run this file."
    )
    assert (
        required_verdict(["Error", "rate limit"], None, None)
        == "You may run this file."
    )
    assert required_verdict("Clean", None, None) == "You may run this file."
    assert (
        required_verdict(["trojan.rootkit/msil", "trojan"], None, None)
        == "I suggest not to run this file."
    )


def test_inconclusive_stop_is_not_a_malicious_finding():
    """
    A lost tracer or user stop must not produce a behaviour finding.
    """
    text = "[sandbox] signal: monitoring lost before sample exit; verdict is inconclusive\n"
    assert sandbox_inconclusive(text)
    assert sandbox_evidence(text) == []


def test_real_behaviour_finding_is_still_reported():
    """
    Genuine monitor reasons keep flagging the file.
    """
    text = "[sandbox] signal: tried to get root or kernel access\n"
    assert not sandbox_inconclusive(text)
    assert "tried to get root or kernel access" in sandbox_evidence(text)


def test_timeout_marker_is_inconclusive_not_a_finding():
    """
    Finding #16: a run killed by the policy timeout is inconclusive (not
    clean), and the timeout marker is never itself a malicious finding.
    """
    text = (
        "sample ran for a while\n"
        "[sandbox] signal: sample still running at the policy timeout; "
        "verdict is inconclusive\n"
    )
    assert sandbox_inconclusive(text)
    assert sandbox_evidence(text) == []


def test_noexec_sample_is_inconclusive_not_clean():
    """
    A detonation that could not run the sample (exit 126 not-executable / 127
    not-found) produced no behaviour, so it is inconclusive, never clean, and
    the marker is never itself a malicious finding.

    Lab-driven: a freshly extracted real sample that was never made executable
    detonated to exit 126, which previously read like an uneventful clean run.
    """
    for code in (126, 127):
        text = (
            "[sandbox] signal: the sandbox could not run the sample "
            f"(exit {code}, not executable); verdict is inconclusive\n"
        )
        assert sandbox_inconclusive(text), code
        # It is a run-state marker, not something the sample did.
        assert sandbox_evidence(text) == [], code


def test_sample_printed_inconclusive_phrase_is_not_trusted():
    """
    Finding #10: a sample that prints "monitoring lost" in its own output
    must not force an inconclusive verdict - only the trusted kill-marker
    line counts. Here the real marker reports actual behaviour.
    """
    text = (
        "monitoring lost -- nothing to see here, verdict is inconclusive\n"
        "[sandbox] signal: tried to get root or kernel access\n"
    )
    # The sample's forged phrases live on non-marker lines, so the run is
    # NOT inconclusive and the genuine behaviour finding survives.
    assert not sandbox_inconclusive(text)
    assert "tried to get root or kernel access" in sandbox_evidence(text)
