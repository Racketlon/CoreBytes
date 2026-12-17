"""
Tests for Engine Module
Verifies the engine initializes correctly and handles boundary
cases for OS check, OSINT, static analysis (PE + ELF), and
dynamic analysis.
External dependencies (VirusTotal API, Hybrid Analysis sandbox,
PE files) are not always available, so tests validate behaviour
at the boundaries: missing files, ELF binaries, no internet.
"""

from pathlib import Path

import pytest

from corebytes.core.engine import Engine


class TestEngine:
    """
    Tests for the Engine class.
    """

    def test_init(self):
        """
        Engine initialization must not raise.
        All sub-components are instantiated in __init__.
        """
        engine = Engine()
        assert engine.decoder_analyzer is not None
        assert engine.detect_os is not None
        assert engine.elf_analyzer is not None
        assert engine.ioc_extractor is not None
        assert engine.pefile_analyzer is not None
        assert engine.yara_analyzer is not None
        assert engine.hybrid_analysis is not None
        assert engine.virustotal is not None
        assert engine.hashing is not None
        assert engine.json_formatter is not None
        assert engine.network is not None

    def test_check_os_file_support_no_file(self):
        """
        A non-existent file should return [False, error_message].
        DetectOS returns [None, None] on failure, so the engine
        reports the file format does not match the host OS.
        """
        engine = Engine()
        result = engine.check_os_file_support(Path("/nonexistent.exe"))

        assert result[0] is False
        assert "not" in result[1].lower()

    def test_check_os_file_support_exe_on_linux(self):
        """
        An actual ELF binary on Linux should return [True, None]
        because the host OS (Linux) matches the file target OS.
        """
        engine = Engine()
        result = engine.check_os_file_support(Path("/bin/ls"))

        assert result[0] is True
        assert result[1] is None

    @pytest.mark.network
    def test_osint_clean_file(self):
        """
        osint on a known benign file returns ['Clean'] when
        VirusTotal has seen it with no malicious detections.

        Needs live VirusTotal connectivity and a configured API key, so it is
        marked ``network`` and skipped in CI (``-m "not network"``); the result
        also depends on VT's current view of the sample (it may answer
        "Unknown or Unseen"), which is why it is an integration check, not a
        unit test.
        """
        engine = Engine()
        result = engine.osint(Path("/bin/ls"))

        assert isinstance(result, list)
        assert len(result) == 1
        assert result[0] == "Clean"

    def test_osint_no_file(self):
        """
        osint on a non-existent file raises FileNotFoundError
        when internet is available (hash generation fails before
        the VirusTotal lookup).
        """
        engine = Engine()
        try:
            engine.osint(Path("/nonexistent_xyz.exe"))
            assert False, "expected FileNotFoundError"
        except FileNotFoundError:
            pass

    def test_static_malware_analysis_elf(self):
        """
        An ELF binary is detected as Linux and analyzed through
        ELFAnalyzer. The result is a non-empty list of section
        analysis entries.
        """
        engine = Engine()
        result = engine.static_malware_analysis(Path("/bin/ls"))

        assert isinstance(result, list)
        assert len(result) > 0

    def test_static_malware_analysis_unknown(self):
        """
        A file that is neither PE nor ELF returns
        'Unsupported file format'.
        """
        engine = Engine()
        result = engine.static_malware_analysis(Path("/dev/null"))

        assert result == ["Unsupported file format"]

    def test_static_parse_error_keeps_yara_verdict(self, tmp_path, monkeypatch):
        """
        A structural parse failure must not discard the YARA verdict.

        Regression for the goblin all-or-nothing ELF parse: YARA runs *before*
        the structural parse, so an exception from the parser used to abort the
        whole stage and throw away an already-computed malicious YARA marker
        (observed on real MalwareBazaar ELFs that goblin rejects but LIEF
        parses). The engine must keep the marker and the OS entry, surface a
        "structure unavailable" note, and let the trusted verdict stand - fail
        closed on the structure, never on the detection (invariants 5, 8 & 9).

        Args:
            tmp_path: Pytest temporary directory for the sample file.
            monkeypatch: Pytest monkeypatch fixture.

        Returns:
            None
        """
        from corebytes.cli import verdict as verdict_rules
        from corebytes.config.constants import STATIC_YARA_MARKER_KEY

        # A real file whose first two bytes are not a shebang, so the Linux
        # branch proceeds to the (stubbed) structural parse.
        sample = tmp_path / "broken.elf"
        sample.write_bytes(b"\x7fELF" + b"\x00" * 60)

        engine = Engine()
        monkeypatch.setattr(
            engine.detect_os,
            "get_os_by_file",
            lambda path, ai=False: ["Linux", "stub"],
        )
        monkeypatch.setattr(
            engine.yara_analyzer,
            "analyze",
            lambda path: {
                "is_malicious": True,
                "threat_level": "HIGH",
                "matched_rules": ["TEST_RULE"],
            },
        )

        def _boom() -> None:
            raise ValueError("Not a valid ELF file")

        monkeypatch.setattr(engine.elf_analyzer, "parse", _boom)

        # Must not raise, even though the structural parser did.
        result = engine.static_malware_analysis(sample)

        # The trusted YARA marker survives the parse error...
        markers = [
            e for e in result if isinstance(e, dict) and STATIC_YARA_MARKER_KEY in e
        ]
        assert markers, "YARA marker was discarded by the parse error"
        assert markers[0][STATIC_YARA_MARKER_KEY]["is_malicious"] is True
        # ...so the required verdict still refuses the file...
        assert (
            verdict_rules.required_verdict(None, None, result)
            == "I suggest not to run this file."
        )
        # ...and the human still sees why structural analysis stopped.
        assert any(
            isinstance(e, list) and e and "structure unavailable" in str(e[0]).lower()
            for e in result
        )

    def test_dynamic_malware_analysis_fails(self):
        """
        dynamic_malware_analysis on a real file returns
        ['Failed'] or ['No Internet'] since Hybrid Analysis
        either cannot submit or the API key is missing.
        """
        engine = Engine()
        result = engine.dynamic_malware_analysis(
            Path("/bin/ls"),
            testing=True,
            fixed_id=140,
        )

        assert isinstance(result, list)
        assert len(result) == 1

    def test_dynamic_malware_analysis_reports_progress(self, monkeypatch):
        """
        While the Hybrid Analysis job runs, the wait counter hook
        receives every elapsed interval until the state SUCCESS.
        """
        import corebytes.core.engine as engine_module

        monkeypatch.setattr(engine_module, "sleep", lambda seconds: None)

        class FakeHA:
            """
            Stand-in whose first polls are pending, then succeeded.
            """

            def __init__(self):
                self.states = iter(["RUNNING", "RUNNING", "SUCCESS"])

            def submit_file(self, environment_id, file_path):
                return {"job_id": "j1"}

            def report_id_state(self, job_id):
                return {"state": next(self.states)}

            def report_id_summary(self, job_id):
                return {
                    "av_detect": 0,
                    "vx_family": "none",
                    "threat_score": 0,
                    "verdict": "no verdict",
                    "signatures": [],
                }

        engine = Engine()
        engine.network = type(
            "FakeNetwork", (), {"check_internet": lambda _self: True}
        )()
        engine.hybrid_analysis = FakeHA()

        ticks = []
        result = engine.dynamic_malware_analysis(
            Path("/bin/ls"),
            testing=True,
            fixed_id=140,
            progress=ticks.append,
        )

        assert ticks == [0, 5, 10]
        assert "Verdict: no verdict" in result[0]
