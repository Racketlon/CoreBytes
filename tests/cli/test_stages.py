"""
Tests for the CLI analysis stages.
Each stage wraps one engine call and renders its result. The engine, the
AI client and the console are replaced with fakes so the tests exercise
the stage logic without a sandbox or a model.
"""

from pathlib import Path

import corebytes.cli.stages as stages
from corebytes.cli.stages import (
    _elapsed_text,
    check_os,
    run_ai_assessment,
    run_dynamic_analysis,
    run_osint,
    run_static_analysis,
    sandbox_stage,
)
from corebytes.config.configs import AI_DISCLAIMER


class FakeEngine:
    """
    A stand-in engine whose return values and calls are inspectable.
    """

    def __init__(self):
        self.os_result = (True, None)
        self.osint_result = ["Clean"]
        self.static_result = []
        self.dynamic_result = ["Failed"]
        self.sandbox_code = 0
        self.sandbox_result = None
        self.last_sandbox_output = ""
        self.calls = []

    def check_os_file_support(self, path):
        self.calls.append(("check_os", path))
        return self.os_result

    def osint(self, path, ai=False):
        self.calls.append(("osint", path))
        return self.osint_result

    def static_malware_analysis(self, path, ai=False):
        self.calls.append(("static", path))
        return self.static_result

    def dynamic_malware_analysis(self, path, ai=False, progress=None):
        self.calls.append(("dynamic", path))
        self.progress = progress
        return self.dynamic_result

    def sandbox(self, path, argv, trace_consumer=None):
        self.calls.append(("sandbox", path, argv, trace_consumer))
        return self.sandbox_code


class FakeAI:
    """
    A stand-in Ollama client that records the payload it was sent.
    """

    def __init__(self, content="You may run this file."):
        self.content = content
        self.calls = []

    def chat(self, data, verbose=False):
        self.calls.append((data, verbose))
        return {"message": {"content": self.content}}


def _install(monkeypatch, engine=None, ai=None):
    engine = engine or FakeEngine()
    ai = ai or FakeAI()
    monkeypatch.setattr(stages, "engine", engine)
    monkeypatch.setattr(stages, "ai", ai)
    monkeypatch.setattr(stages, "show_policy", lambda *a, **k: None)
    return engine, ai


class TestCheckOs:
    """
    Tests for check_os.
    """

    def test_supported(self, capture, monkeypatch):
        """
        A supported host/file pair returns True.
        """
        engine, _ = _install(monkeypatch)
        engine.os_result = (True, None)
        capture(stages)
        assert check_os(Path("/bin/ls")) is True

    def test_unsupported(self, capture, monkeypatch):
        """
        An unsupported pair returns False and shows the reason.
        """
        engine, _ = _install(monkeypatch)
        engine.os_result = (False, "Windows binary on Linux")
        buffer = capture(stages)
        assert check_os(Path("sample.exe")) is False
        assert "Windows binary on Linux" in buffer.getvalue()


class TestRunOsint:
    """
    Tests for run_osint.
    """

    def test_returns_result(self, capture, monkeypatch):
        """
        The raw OSINT result is returned unchanged.
        """
        engine, _ = _install(monkeypatch)
        engine.osint_result = ["Clean"]
        capture(stages)
        assert run_osint(Path("/bin/ls")) == ["Clean"]

    def test_flagged_dict_shows_one_merged_verdict(self, capture, monkeypatch):
        """
        The fact sentence and the advice share the OSINT panel.
        """
        stats = {"malicious": 20, "suspicious": 0, "undetected": 44}
        engine, _ = _install(monkeypatch)
        engine.osint_result = [stats, "ELF", "Trojan.Linux.Agent", "trojan"]
        buffer = capture(stages)
        result = run_osint(Path("/bin/ls"))

        assert result == engine.osint_result
        text = " ".join(buffer.getvalue().split())
        assert "VirusTotal flagged this file as malicious (20 of 64 engines" in text
        assert "suggested label: Trojan.Linux.Agent" in text
        assert "I suggest not to run this file" in text
        # The old double-panel shape must not come back.
        assert "20 of 64 engines flagged this file" not in text

    def test_clean_dict_still_shows_plain_counts(self, capture, monkeypatch):
        """
        A dict without detections keeps the count line, no advice.
        """
        stats = {"malicious": 0, "suspicious": 0, "undetected": 40}
        engine, _ = _install(monkeypatch)
        engine.osint_result = [stats, "ELF", "unknown", "unknown"]
        buffer = capture(stages)
        run_osint(Path("/bin/ls"))

        text = " ".join(buffer.getvalue().split())
        assert "0 of 40 engines flagged this file" in text
        assert "I suggest not to run this file" not in text


class TestRunStaticAnalysis:
    """
    Tests for run_static_analysis.
    """

    def test_list_result_is_rendered(self, capture, monkeypatch):
        """
        A list of section entries is returned unchanged.
        """
        engine, _ = _install(monkeypatch)
        engine.static_result = [["Entropy High", "body"], ["Windows", "PE32"]]
        buffer = capture(stages)
        assert run_static_analysis(Path("/bin/ls")) == engine.static_result
        assert "Entropy High" in buffer.getvalue()

    def test_string_result_is_rendered(self, capture, monkeypatch):
        """
        A plain string result is returned and shown.
        """
        engine, _ = _install(monkeypatch)
        engine.static_result = "Unsupported file format"
        buffer = capture(stages)
        assert run_static_analysis(Path("/dev/null")) == "Unsupported file format"
        assert "Unsupported file format" in buffer.getvalue()


class TestRunDynamicAnalysis:
    """
    Tests for run_dynamic_analysis.
    """

    def test_returns_result(self, capture, monkeypatch):
        """
        The raw dynamic result is returned unchanged.
        """
        engine, _ = _install(monkeypatch)
        engine.dynamic_result = ["Failed"]
        capture(stages)
        assert run_dynamic_analysis(Path("/bin/ls")) == ["Failed"]

    def test_passes_a_while_counter_hook(self, capture, monkeypatch):
        """
        The engine call gets a callable for the live wait counter.
        """
        engine, _ = _install(monkeypatch)
        engine.dynamic_result = ["Failed"]
        capture(stages)
        run_dynamic_analysis(Path("/bin/ls"))

        assert callable(engine.progress)

    def test_elapsed_text_counts_seconds_then_minutes(self):
        """
        The counter shows plain seconds first, then "Nmin Ms" style.
        """
        assert _elapsed_text(0) == "0s"
        assert _elapsed_text(42) == "42s"
        assert _elapsed_text(60) == "1min 0s"
        assert _elapsed_text(222) == "3min 42s"


class TestRunAiAssessment:
    """
    Tests for run_ai_assessment.
    """

    def test_short_verdict_gets_disclaimer(self, capture, monkeypatch):
        """
        The short answer is capped and gets the disclaimer.
        """
        _, ai = _install(monkeypatch, ai=FakeAI("This file is safe."))
        capture(stages)
        result = run_ai_assessment(brief="facts")
        assert AI_DISCLAIMER in result
        assert ai.calls == [("facts", False)]

    def test_required_verdict_is_attached(self, capture, monkeypatch):
        """
        A required verdict sentence is forced into the short answer.
        """
        _install(monkeypatch, ai=FakeAI("This file is safe."))
        capture(stages)
        result = run_ai_assessment(
            required="I suggest not to run this file.", name="evil.exe"
        )
        assert "I suggest not to run this file" in result

    def test_verbose_sends_collected_data(self, capture, monkeypatch):
        """
        The long report is sent the full stage dump.
        """
        _, ai = _install(monkeypatch, ai=FakeAI("Long report."))
        monkeypatch.setattr(stages, "collected_data", ["fact one"])
        capture(stages)
        result = run_ai_assessment(verbose=True)
        assert ai.calls == [(["fact one"], True)]
        assert "Long report." in result

    def test_unreachable_ai_does_not_abort_and_notes_it(self, capture, monkeypatch):
        """
        A down/unreachable model never aborts the run: the stage returns a plain
        notice instead of raising, and the overview still carries the disclaimer.
        The AI only explains; its absence must not cost the analysis (invariant 4).
        """

        class FailingAI:
            def chat(self, data, verbose=False):
                raise ConnectionError("Failed to connect to Ollama.")

        _install(monkeypatch, ai=FailingAI())
        capture(stages)
        result = run_ai_assessment(brief="facts")  # no required -> overview path
        assert "AI explanation unavailable" in result
        assert AI_DISCLAIMER in result

    def test_unreachable_ai_still_shows_required_verdict(self, capture, monkeypatch):
        """
        Even when the model is unreachable, the authoritative rule-computed
        verdict still reaches the user through apply_required_verdict.
        """

        class FailingAI:
            def chat(self, data, verbose=False):
                raise ConnectionError("Failed to connect to Ollama.")

        _install(monkeypatch, ai=FailingAI())
        capture(stages)
        result = run_ai_assessment(
            required="I suggest not to run this file.", name="evil.exe"
        )
        assert "I suggest not to run this file" in result


class TestSandboxStage:
    """
    Tests for sandbox_stage.
    """

    def test_result_code_gets_translated(self, capture, monkeypatch):
        # 1073807364 (0x40010004) is the Sandboxie terminator's exit
        # code after the policy hard-killed the run: a bare number
        # means nothing to a reader, so the decoder adds the meaning.
        assert stages._sandbox_result_text(stages.SANDBOXIE_KILL_EXIT_CODE) == (
            "1073807364 (run ended by the policy timeout or monitor stop)"
        )
        # When the run's full result was propagated, the note names
        # the ending exactly instead of hedging between the two.
        assert (
            stages._sandbox_result_text(stages.SANDBOXIE_KILL_EXIT_CODE, stopped=True)
            == "1073807364 (monitor stopped the run)"
        )
        assert (
            stages._sandbox_result_text(stages.SANDBOXIE_KILL_EXIT_CODE, timed_out=True)
            == "1073807364 (policy timeout ended the run)"
        )
        # Contradictory flags fall back to the honest summary.
        assert (
            stages._sandbox_result_text(
                stages.SANDBOXIE_KILL_EXIT_CODE, stopped=True, timed_out=True
            )
            == "1073807364 (run ended by the policy timeout or monitor stop)"
        )
        # The did-not-start sentinel (the sandbox could not launch at all)
        # reads as plain text, with NO number at all - never a bare "-1".
        assert stages._sandbox_result_text(-1) == "run did not start"
        # A Linux monitor stop kills the running sample with SIGTERM, so the raw
        # code is -15 WITH stopped=True - a contained run, not a launch failure.
        # It must keep the stop note AND never print the negative: the signal is
        # shown in its named, non-negative form (regression: service_sync was
        # caught opening a raw socket and the line read "-15 (run did not
        # start)" - wrong on both counts).
        stopped = stages._sandbox_result_text(-15, stopped=True)
        assert stopped == "killed by signal 15 (TERM) (monitor stopped the run)"
        assert "-15" not in stopped and "-" not in stopped.split("(")[0]
        # A policy timeout kills with SIGKILL (-9); same rule, timeout wording.
        assert (
            stages._sandbox_result_text(-9, timed_out=True)
            == "killed by signal 9 (KILL) (policy timeout ended the run)"
        )
        # A sample that crashes on its own signal (SIGSEGV, no monitor stop and
        # no timeout) is a run that happened, not a sentinel: name the signal,
        # still no minus sign.
        assert stages._sandbox_result_text(-11) == "killed by signal 11 (SEGV)"
        assert stages._sandbox_result_text(2) == "2"
        assert stages._sandbox_result_text(None) == "n/a"

    def test_sandbox_endings_read_the_engine_result(self, monkeypatch):
        """
        The flags come from the engine's SandboxResult, tolerantly.
        """
        from corebytes.sandbox.result import SandboxResult

        engine = FakeEngine()
        assert stages._sandbox_endings(engine) == (False, False)
        engine.sandbox_result = SandboxResult(
            exit_code=stages.SANDBOXIE_KILL_EXIT_CODE,
            timed_out=True,
            duration_seconds=30.0,
            backend="sandboxie",
        )
        assert stages._sandbox_endings(engine) == (False, True)

    def test_monitor_stop_names_the_ending_on_the_console(self, capture, monkeypatch):
        """
        A propagated monitor stop reads as one, not as a hedge.
        """
        from corebytes.sandbox.result import SandboxResult

        engine, _ = _install(monkeypatch)
        engine.sandbox_code = stages.SANDBOXIE_KILL_EXIT_CODE
        engine.sandbox_result = SandboxResult(
            exit_code=stages.SANDBOXIE_KILL_EXIT_CODE,
            timed_out=False,
            stopped=True,
            duration_seconds=6.2,
            backend="sandboxie",
        )
        monkeypatch.setattr(stages.Prompt, "ask", staticmethod(lambda *a, **k: "y"))
        capture(stages)
        buffer = capture(stages)
        sandbox_stage(Path("/bin/ls"), [])
        assert "1073807364 (monitor stopped the run)" in buffer.getvalue()

    def test_translated_result_reaches_the_console(self, capture, monkeypatch):
        engine, _ = _install(monkeypatch)
        engine.last_sandbox_output = "ran fine"
        engine.sandbox_code = stages.SANDBOXIE_KILL_EXIT_CODE
        monkeypatch.setattr(stages.Prompt, "ask", staticmethod(lambda *a, **k: "y"))
        capture(stages)
        buffer = capture(stages)
        sandbox_stage(Path("/bin/ls"), [])
        assert (
            "1073807364 (run ended by the policy timeout or monitor stop)"
            in buffer.getvalue()
        )

    def test_trace_prefix_names_the_host_evidence_stream(self):
        """
        The prefix is computed once from the host OS in constants.
        """
        from corebytes.config import constants

        expected = "sysmon" if constants.os.name == "nt" else "strace"
        assert constants.TRACE_TOOL == expected
        assert constants.TRACE_PREFIX == f"[{expected}] "
        # stages consumes the constant, it does not recompute it.
        assert stages.TRACE_PREFIX == constants.TRACE_PREFIX

    def test_acceptance_prompt_runs_the_sandbox(self, capture, monkeypatch):
        """
        Answering the prompt with yes runs the sandbox.
        """
        engine, _ = _install(monkeypatch)
        monkeypatch.setattr(stages.Prompt, "ask", staticmethod(lambda *a, **k: "y"))
        engine.last_sandbox_output = "captured"
        capture(stages)
        assert sandbox_stage(Path("/bin/ls"), ["-l"]) == "captured"
        assert [call[:3] for call in engine.calls] == [
            ("sandbox", Path("/bin/ls"), ["-l"])
        ]
        # The trace consumer is always wired: the flag decides only who
        # receives the lines, and the sandbox core never knows either.
        assert callable(engine.calls[0][3])

    def test_declined_prompt_skips(self, capture, monkeypatch):
        """
        Answering no skips the sandbox and returns None.
        """
        engine, _ = _install(monkeypatch)
        monkeypatch.setattr(stages.Prompt, "ask", staticmethod(lambda *a, **k: "n"))
        buffer = capture(stages)
        assert sandbox_stage(Path("/bin/ls"), []) is None
        assert ("sandbox", Path("/bin/ls"), []) not in engine.calls
        assert "Skipping sandbox" in buffer.getvalue()

    def test_accepted_prompt_runs(self, capture, monkeypatch):
        """
        Answering yes runs the sandbox.
        """
        engine, _ = _install(monkeypatch)
        engine.last_sandbox_output = "captured"
        monkeypatch.setattr(stages.Prompt, "ask", staticmethod(lambda *a, **k: "y"))
        capture(stages)
        assert sandbox_stage(Path("/bin/ls"), []) == "captured"

    def test_enoexec_gets_an_honest_note(self, capture, monkeypatch):
        """
        A wrong-architecture sample is explained, not left as exit 1.
        """
        engine, _ = _install(monkeypatch)
        engine.last_sandbox_output = (
            'execve("sample.elf", []) = -1 ENOEXEC (Exec format error)'
        )
        monkeypatch.setattr(stages.Prompt, "ask", staticmethod(lambda *a, **k: "y"))
        capture(stages)
        buffer = capture(stages)
        sandbox_stage(Path("sample.elf"), [])
        assert "another CPU architecture" in buffer.getvalue()
