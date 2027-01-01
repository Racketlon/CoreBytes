"""
Tests for the CLI cache view module.
A cache hit is served as a stored analysis instead of re-running the
pipeline. The module only renders the entry, so the tests check the facts
that end up on screen.
"""

import corebytes.cli.cache_view as cache_view
from corebytes.cli.cache_view import show_cache_hit


def _entry(**overrides):
    base = {
        "file": "sample.bin",
        "analyzed_at": "2026-01-01T00:00:00",
        "stages": ["static", "osint"],
        "osint": "Clean",
        "dynamic": "No Internet",
        "sandbox": ["tried to get root"],
        "ai": "You may run this file.",
    }
    base.update(overrides)
    return base


class TestShowCacheHit:
    """
    Tests for show_cache_hit.
    """

    def test_prints_hash_and_file(self, capture):
        """
        The stored entry shows the hash, size and file name.
        """
        buffer = capture(cache_view)
        show_cache_hit(_entry(), "abc123", 42)
        out = buffer.getvalue()
        assert "abc123" in out
        assert "42 bytes" in out
        assert "sample.bin" in out

    def test_lists_stages_covered(self, capture):
        """
        The stages the cached run covered are listed.
        """
        buffer = capture(cache_view)
        show_cache_hit(_entry(stages=["static", "dynamic"]), "d", 1)
        assert "static, dynamic" in buffer.getvalue()

    def test_optional_sections(self, capture):
        """
        VirusTotal, Hybrid Analysis and sandbox facts are shown.
        """
        buffer = capture(cache_view)
        show_cache_hit(_entry(), "d", 1)
        out = buffer.getvalue()
        assert "VirusTotal: Clean" in out
        assert "Hybrid Analysis: No Internet" in out
        assert "Sandbox behaviour: tried to get root" in out

    def test_missing_optional_sections(self, capture):
        """
        An entry without optional data still renders cleanly.
        """
        buffer = capture(cache_view)
        show_cache_hit(_entry(osint=None, dynamic=None, sandbox=None), "d", 1)
        out = buffer.getvalue()
        assert "VirusTotal" not in out
        assert "Hybrid Analysis" not in out
        assert "Sandbox behaviour" not in out

    def test_defaults_for_missing_fields(self, capture):
        """
        Missing fields fall back to placeholders instead of raising.
        """
        buffer = capture(cache_view)
        show_cache_hit({}, "d", 1)
        out = buffer.getvalue()
        assert "analysed earlier" in out
        assert "File: ?" in out

    def test_unblocked_entry_advises_no_cache(self, capture):
        """
        A normal (non-blocked) cache hit may be re-run with --no-cache, so it
        points the user at that flag.
        """
        buffer = capture(cache_view)
        show_cache_hit(_entry(), "d", 1)
        out = buffer.getvalue()
        assert "Use --no-cache to analyse again" in out

    def test_blocked_entry_does_not_advise_no_cache(self, capture):
        """
        A blocked entry is a standing safety refusal that --no-cache does NOT
        override, so it must never tell the user to "use --no-cache" (the
        contradiction a user who just passed --no-cache saw); it names removing
        the cache entry as the only way to re-analyse.

        Regression: service_sync was blocked in the cache and a `--no-cache`
        run still printed "Use --no-cache to analyse again".
        """
        buffer = capture(cache_view)
        show_cache_hit(_entry(blocked=True), "d", 1)
        out = buffer.getvalue()
        assert "Use --no-cache to analyse again" not in out
        assert "--no-cache does not override it" in out
        assert "remove this file" in out
