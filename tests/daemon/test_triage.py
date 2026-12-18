"""Tests for the daemon's static-only triage."""

from corebytes.config.constants import STATIC_YARA_MARKER_KEY
from corebytes.core.analysis_cache import AnalysisCache, hash_file
from corebytes.daemon.triage import Triage, triage_file


class StubEngine:
    """A stand-in for ``Engine`` whose static stage returns a canned result."""

    def __init__(self, result):
        self.result = result
        self.calls = 0

    def static_malware_analysis(self, path, ai: bool = False):
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _cache(tmp_path) -> AnalysisCache:
    return AnalysisCache(path=tmp_path / "cache.json")


def test_benign_result_is_clean(tmp_path):
    """No trusted scanner hit -> CLEAN."""
    sample = tmp_path / "a.bin"
    sample.write_bytes(b"benign bytes")
    engine = StubEngine([["Detected OS: ELF Executable"]])

    result = triage_file(sample, engine, _cache(tmp_path), 10_000_000)
    assert result.status is Triage.CLEAN


def test_yara_marker_is_flagged(tmp_path):
    """A trusted YARA malicious marker -> FLAGGED (invariant 5)."""
    sample = tmp_path / "m.bin"
    sample.write_bytes(b"x")
    marker = {STATIC_YARA_MARKER_KEY: {"is_malicious": True, "matches": ["SUSP_x"]}}
    engine = StubEngine([["Detected OS: ELF"], marker])

    result = triage_file(sample, engine, _cache(tmp_path), 10_000_000)
    assert result.status is Triage.FLAGGED


def test_engine_exception_fails_closed(tmp_path):
    """An engine error triages to NEEDS_ATTENTION, never CLEAN."""
    sample = tmp_path / "e.bin"
    sample.write_bytes(b"x")
    engine = StubEngine(RuntimeError("parser blew up"))

    result = triage_file(sample, engine, _cache(tmp_path), 10_000_000)
    assert result.status is Triage.NEEDS_ATTENTION


def test_non_list_result_fails_closed(tmp_path):
    """A string (engine error channel) triages to NEEDS_ATTENTION."""
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"x")
    engine = StubEngine("could not parse")

    result = triage_file(sample, engine, _cache(tmp_path), 10_000_000)
    assert result.status is Triage.NEEDS_ATTENTION


def test_large_file_is_skipped_without_analysis(tmp_path):
    """A file over the cap is noted, not analysed."""
    sample = tmp_path / "big.bin"
    sample.write_bytes(b"x" * 2000)
    engine = StubEngine([["Detected OS: ELF"]])

    result = triage_file(sample, engine, _cache(tmp_path), 1000)
    assert result.status is Triage.SKIPPED_LARGE
    assert engine.calls == 0  # never ran the static stage


def test_already_cached_file_is_skipped(tmp_path):
    """A file already in the analysis cache is not re-triaged."""
    sample = tmp_path / "c.bin"
    sample.write_bytes(b"already analysed")
    digest, _size = hash_file(sample)
    cache = _cache(tmp_path)
    cache.put(digest, {"stages": ["static"]})
    engine = StubEngine([["Detected OS: ELF"]])

    result = triage_file(sample, engine, cache, 10_000_000)
    assert result.status is Triage.ALREADY_ANALYSED
    assert engine.calls == 0
