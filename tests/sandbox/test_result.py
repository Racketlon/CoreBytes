"""
Tests for the shared SandboxResult module - especially the output
impersonation defense.
The captured output stream is fully sample-controlled; the one trusted
line shape in it is the kill marker the sandbox appends itself. These
tests pin that a sample cannot impersonate the runtime by printing that
shape first.
"""

from corebytes.sandbox.result import KILL_MARKER, SandboxResult, strip_kill_markers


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
