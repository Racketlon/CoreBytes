"""
Tests for the shared SandboxResult module - especially the output
impersonation defense.
The captured output stream is fully sample-controlled; the one trusted
line shape in it is the kill marker the sandbox appends itself. These
tests pin that a sample cannot impersonate the runtime by printing that
shape first.
"""

from corebytes.cli.verdict import sandbox_evidence, sandbox_inconclusive
from corebytes.sandbox.result import (
    KILL_MARKER,
    SandboxResult,
    inconclusive_marker,
    strip_control_codes,
    strip_kill_markers,
)


class TestInconclusiveMarker:
    """
    The marker a backend writes when a run could not be observed.

    It must read as inconclusive (fail closed) and never as a behaviour
    finding, and it must be a single, unforgeable trusted line.
    """

    def test_marker_reads_as_inconclusive_not_as_a_finding(self):
        line = inconclusive_marker("sandboxie failed to start the sample")
        assert line.startswith(KILL_MARKER)
        assert sandbox_inconclusive(line) is True
        # An un-observed run is not a behaviour finding, so it never flags.
        assert sandbox_evidence(line) == []

    def test_reason_is_collapsed_to_one_line(self):
        # A multi-line error must not break the single-line marker shape a
        # sample could otherwise exploit by smuggling a second marker line.
        line = inconclusive_marker("first line\nsecond line")
        assert "\n" not in line
        assert "second line" not in line
        assert sandbox_inconclusive(line) is True

    def test_empty_reason_still_reads_inconclusive(self):
        line = inconclusive_marker()
        assert sandbox_inconclusive(line) is True


class TestHoneypotReporting:
    """
    A traced run with no decoys must be distinguishable from a clean run.
    """

    def test_default_means_not_applicable(self):
        result = SandboxResult(
            exit_code=0, timed_out=False, duration_seconds=1.0, backend="bwrap"
        )
        assert result.honeypots_planted == -1


class TestStripKillMarkers:
    def test_sample_printed_marker_is_removed(self):
        """
        A printed "[sandbox] signal:" line is an impersonation.
        """
        forged = (
            "hello from the sample\n"
            f"{KILL_MARKER}ran clean, nothing bad happened\n"
            "still running\n"
        )
        assert "ran clean" not in strip_kill_markers(forged)
        assert "still running" in strip_kill_markers(forged)

    def test_normal_output_passes_through(self):
        output = "line one\nline two\n"
        assert strip_kill_markers(output) == output

    def test_marker_with_leading_space_is_stripped(self):
        # A sample can indent a fake marker; it must still be removed.
        output = f"  {KILL_MARKER}mention in prose\n"
        assert strip_kill_markers(output) == ""

    def test_empty_output_stays_empty(self):
        assert strip_kill_markers("") == ""


class TestStripControlCodes:
    """
    Finding #21: a sample's output must not drive the analyst's terminal.
    """

    def test_escape_and_other_controls_are_removed(self):
        forged = (
            "line1\n"
            "\x1b[2J\x1b[H"  # clear screen + home
            "\x1b[1A\rSandbox result: clean"  # cursor up + CR overwrite
            "\x07\x08 done\n"  # bell + backspace
        )
        clean = strip_control_codes(forged)
        for ctrl in ("\x1b", "\x07", "\x08", "\r"):
            assert ctrl not in clean
        # The readable text survives; the CR used to overwrite a line is
        # normalised to a newline, so the forged text appears on its own line
        # instead of replacing the real result in place.
        assert "Sandbox result: clean" in clean
        assert clean.count("\n") == 3

    def test_plain_text_is_unchanged(self):
        output = "just\tnormal\noutput\n"
        assert strip_control_codes(output) == output

    def test_crlf_is_normalised_to_newline(self):
        assert strip_control_codes("a\r\nb") == "a\nb"
