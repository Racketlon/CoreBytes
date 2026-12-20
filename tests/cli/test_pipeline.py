"""
Tests for the CLI pipeline wiring.
The pipeline owns the order of the stages and the caching decision. The
stage functions, the cache and the hasher are replaced with recorders so
the tests can assert which stage ran, in what order and what was stored.
"""

from pathlib import Path

import pytest

import corebytes.cli.pipeline as pipeline


class FakeCache:
    """
    A cache that returns a fixed entry and records what is stored.
    """

    def __init__(self, entry=None):
        self.entry = entry
        self.gets = []
        self.puts = []

    def get(self, digest, wanted):
        self.gets.append((digest, wanted))
        return self.entry

    def put(self, digest, data):
        self.puts.append((digest, data))

    def update(self, digest, mutate):
        current = self.entry if isinstance(self.entry, dict) else {}
        record = mutate(dict(current))
        if record is not None:
            self.puts.append((digest, record))
            self.entry = record


def _args(**overrides):
    base = {
        "file": "sample.bin",
        "no_vt": False,
        "no_ha": False,
        "no_cache": False,
        "long_ai": False,
        "yes": False,
        "debug": False,
        "log": False,
        "background": False,
        "sample_args": [],
    }
    base.update(overrides)
    return type("Args", (), base)()


class Recorder:
    """
    A callable that records its calls and returns a fixed value.
    """

    def __init__(self, value=None):
        self.value = value
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.value


@pytest.fixture
def wire(monkeypatch):
    """
    Install recorder stages and return them plus the fake cache.
    """

    def _wire(entry=None, hash_result=("digest", 7), hash_error=None):
        cache = FakeCache(entry)
        monkeypatch.setattr(pipeline, "AnalysisCache", lambda: cache)
        if hash_error is not None:

            def _hash(_path):
                raise hash_error

        else:
            _hash = lambda _path: hash_result
        monkeypatch.setattr(pipeline, "hash_file", _hash)
        monkeypatch.setattr(pipeline, "collected_data", [])

        recorders = {
            "show_cache_hit": Recorder(),
            "run_osint": Recorder(["Clean"]),
            "run_static_analysis": Recorder(None),
            "run_dynamic_analysis": Recorder(None),
            "sandbox_stage": Recorder(None),
            "run_ai_assessment": Recorder("AI"),
        }
        for name, recorder in recorders.items():
            monkeypatch.setattr(pipeline, name, recorder)
        return cache, recorders

    return _wire


def _path(tmp_path) -> Path:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"0123456789")
    return target


class TestCacheHit:
    """
    Tests for the cache-hit path.
    """

    def test_hit_serves_stored_entry_and_runs_sandbox(self, capture, wire, tmp_path):
        """
        A cache hit skips the scanners and goes straight to the sandbox.
        """
        cache, rec = wire(entry={"stages": ["static"], "file": "old"})
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert len(rec["show_cache_hit"].calls) == 1
        assert len(rec["sandbox_stage"].calls) == 1
        args, kwargs = rec["sandbox_stage"].calls[0]
        assert rec["run_osint"].calls == []
        assert rec["run_static_analysis"].calls == []
        assert cache.puts == []

    def test_blocked_entry_is_not_executed(self, capture, wire, tmp_path):
        """
        A cached malicious entry is reported and never executed.
        """
        _, rec = wire(entry={"blocked": True, "stages": ["static"]})
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert len(rec["show_cache_hit"].calls) == 1
        assert rec["sandbox_stage"].calls == []

    def test_cache_hit_with_behaviour_gets_a_stop_report(self, capture, wire, tmp_path):
        """
        A re-run that misbehaves again is reported without an overview.
        """
        cache, rec = wire(entry={"stages": ["static"], "file": "old"})
        rec["sandbox_stage"].value = (
            "[sandbox] signal: tried to get root or kernel access"
        )
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert len(rec["run_ai_assessment"].calls) == 1
        kwargs = rec["run_ai_assessment"].calls[0][1]
        assert kwargs["title"] == "Sandbox stopped this file"
        assert kwargs["findings"] == ["tried to get root or kernel access"]
        # Finding #6: a stop earned on a cache-hit re-run must be persisted
        # as a block, so the file is refused next time instead of re-run.
        assert len(cache.puts) == 1
        _, stored = cache.puts[0]
        assert stored["blocked"] is True

    def test_inconclusive_run_is_not_cleared_or_cached(self, capture, wire, tmp_path):
        """
        A detonation that did not conclude (box never started, tracer lost,
        or a timeout) must not read as clean: the pre-detonation overview is
        overridden with an inconclusive note carrying the trusted reason, and
        no clean entry is cached, so a rerun truly re-detonates (invariant 8,
        fail closed).
        """
        cache, rec = wire(entry={"stages": ["static"], "file": "old"})
        rec["sandbox_stage"].value = (
            "[sandbox] signal: verdict is inconclusive "
            "(Windows detonation needs administrator rights)"
        )
        buf = capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        out = buf.getvalue().lower()
        assert "inconclusive" in out
        # The actionable reason rides along from the trusted marker.
        assert "administrator" in out
        # A run that observed nothing is never stored as a (clean) result.
        assert cache.puts == []
        # Inconclusive is not a behaviour finding: no "stopped" report fires.
        assert rec["run_ai_assessment"].calls == []

    def test_no_cache_flag_reruns_scanners_but_still_checks_block(
        self, capture, wire, tmp_path
    ):
        """
        --no-cache ignores a stored *clean* entry and re-runs the scanners,
        but it still consults the cache for a standing block (finding #6): a
        safety refusal is not a cached convenience that --no-cache can skip.
        """
        cache, rec = wire(entry={"stages": ["static"]})
        capture(pipeline)
        pipeline.run_pipeline(_args(no_cache=True, no_ha=True), _path(tmp_path))

        # The clean entry was not served (scanners re-ran) ...
        assert len(rec["run_osint"].calls) == 1
        assert rec["show_cache_hit"].calls == []
        # ... but the block check still looked at the cache.
        assert len(cache.gets) == 1

    def test_no_cache_flag_still_refuses_a_blocked_entry(self, capture, wire, tmp_path):
        """
        Finding #6: --no-cache (even with --no-vt) must not run a file whose
        bytes already carry a standing malicious verdict.
        """
        _, rec = wire(entry={"blocked": True, "stages": ["static"]})
        capture(pipeline)
        pipeline.run_pipeline(
            _args(no_cache=True, no_vt=True, no_ha=True), _path(tmp_path)
        )

        assert rec["run_osint"].calls == []
        assert rec["sandbox_stage"].calls == []
        assert len(rec["show_cache_hit"].calls) == 1


class TestBackgroundRun:
    """
    --background detaches the detonation; scanners stay out of it.
    """

    def test_background_skips_scanners_but_spawns(self, capture, wire, tmp_path):
        """
        No OSINT/static/dynamic/AI - the pipeline goes to the gate.
        """
        cache, rec = wire(entry=None)
        capture(pipeline)
        pipeline.run_pipeline(_args(background=True), _path(tmp_path))

        assert rec["run_osint"].calls == []
        assert rec["run_static_analysis"].calls == []
        assert rec["run_dynamic_analysis"].calls == []
        assert rec["run_ai_assessment"].calls == []
        assert len(rec["sandbox_stage"].calls) == 1
        assert rec["sandbox_stage"].calls[0][1]["background"] is True
        assert cache.puts == []

    def test_background_reuses_cached_bytes_without_scanners(
        self, capture, wire, tmp_path
    ):
        """
        Repeated detached runs do not re-analyse the same bytes.
        """
        cache, rec = wire(
            entry={"stages": ["osint", "static", "dynamic"], "file": "old"}
        )
        capture(pipeline)
        pipeline.run_pipeline(_args(background=True), _path(tmp_path))

        assert rec["run_osint"].calls == []
        assert len(rec["sandbox_stage"].calls) == 1

    def test_background_refuses_a_blocked_cache_entry(self, capture, wire, tmp_path):
        """
        Cached malicious bytes never reach the detached worker.
        """
        cache, rec = wire(entry={"blocked": True, "stages": ["static"]})
        capture(pipeline)
        pipeline.run_pipeline(_args(background=True), _path(tmp_path))

        assert len(rec["show_cache_hit"].calls) == 1
        assert rec["sandbox_stage"].calls == []

    def test_background_no_cache_still_skips_everything(self, capture, wire, tmp_path):
        """
        --no-cache does not force analysis onto a detached run, but the
        standing-block check still runs first (finding #6).
        """
        cache, rec = wire(entry={"stages": ["static"]})
        capture(pipeline)
        pipeline.run_pipeline(_args(background=True, no_cache=True), _path(tmp_path))

        # The block check consulted the cache; the entry is not blocked, so
        # the detached run proceeds without re-running the scanners.
        assert len(cache.gets) == 1
        assert len(rec["sandbox_stage"].calls) == 1
        assert rec["run_osint"].calls == []


class TestFullRun:
    """
    Tests for runs that go through the scanners.
    """

    def test_static_finding_triggers_ai_and_is_cached(self, capture, wire, tmp_path):
        """
        A static finding reaches the AI step and the result is stored.
        """
        cache, rec = wire(entry=None)
        rec["run_static_analysis"].value = [["Entropy High", "body"]]
        capture(pipeline)
        path = _path(tmp_path)
        pipeline.run_pipeline(_args(no_ha=True), path)

        assert len(rec["run_ai_assessment"].calls) == 1
        assert rec["run_ai_assessment"].calls[0][1]["title"] == "AI Overview"
        assert len(rec["sandbox_stage"].calls) == 1
        assert rec["run_dynamic_analysis"].calls == []
        assert len(cache.puts) == 1
        digest, stored = cache.puts[0]
        assert digest == "digest"
        assert stored["ai"] == "AI"
        assert stored["static_count"] == 1
        assert set(stored["stages"]) == {"static", "osint"}

    def test_timeout_dynamic_does_not_claim_coverage(self, capture, wire, tmp_path):
        """
        A Hybrid Analysis Timeout is a pending job, not a verdict, so it
        must not cover the dynamic stage in the cache.
        """
        cache, rec = wire(entry=None)
        rec["run_dynamic_analysis"].value = [
            "Timeout; submit_result={'job_id': 'j1'}; job_id=j1"
        ]
        rec["run_static_analysis"].value = [["Entropy High", "body"]]
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert set(cache.puts[0][1]["stages"]) == {"static", "osint"}
        assert (
            cache.puts[0][1]["dynamic"]
            == "Timeout; submit_result={'job_id': 'j1'}; job_id=j1"
        )

    def test_failed_dynamic_does_not_claim_coverage(self, capture, wire, tmp_path):
        """
        Same rule for a Failed Hybrid Analysis run.
        """
        cache, rec = wire(entry=None)
        rec["run_dynamic_analysis"].value = ["Failed"]
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert set(cache.puts[0][1]["stages"]) == {"static", "osint"}

    def test_real_dynamic_report_claims_coverage(self, capture, wire, tmp_path):
        """
        A report with a verdict covers the dynamic stage as before.
        """
        cache, rec = wire(entry=None)
        rec["run_dynamic_analysis"].value = [
            "Anti-Virus Detect: 0\nVirus Family: none\nThreat Score: 0\nVerdict: no specific threat"
        ]
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert set(cache.puts[0][1]["stages"]) == {"static", "dynamic", "osint"}

    def test_virustotal_timeout_results_do_not_claim_osint(
        self, capture, wire, tmp_path
    ):
        """
        "No Internet" says nothing about the bytes and "Unknown or
        Unseen" is volatile - neither may cover the osint stage.
        """
        for osint_result in (["No Internet"], ["Unknown or Unseen"], ["Error", "x"]):
            cache, rec = wire(entry=None)
            rec["run_osint"].value = osint_result
            capture(pipeline)
            pipeline.run_pipeline(_args(), _path(tmp_path))

            assert set(cache.puts[0][1]["stages"]) == {"static"}
            assert cache.puts[0][1]["osint"] is None

    def test_overview_comes_before_the_sandbox(self, capture, wire, tmp_path):
        """
        The overview is on screen before the user decides on the run.
        """
        _, rec = wire(entry=None)
        capture(pipeline)
        pipeline.run_pipeline(_args(no_ha=True), _path(tmp_path))

        assert len(rec["run_ai_assessment"].calls) == 1
        # The overview stage ran; the sandbox stage has not produced output yet.
        assert (
            rec["run_ai_assessment"].calls[0][1]["required"] == "You may run this file."
        )

    def test_sandbox_findings_trigger_a_second_report(self, capture, wire, tmp_path):
        """
        Malicious sandbox behaviour is followed by an AI stop report.
        """
        _, rec = wire(entry=None)
        rec["sandbox_stage"].value = (
            "[sandbox] signal: renamed files to an encrypted-looking extension"
        )
        capture(pipeline)
        pipeline.run_pipeline(_args(no_ha=True), _path(tmp_path))

        assert len(rec["run_ai_assessment"].calls) == 2
        first, second = (call[1] for call in rec["run_ai_assessment"].calls)
        assert first["title"] == "AI Overview"
        assert second["title"] == "Sandbox stopped this file"
        assert second["findings"]
        assert second["required"] == "I suggest not to run this file."

    def test_sandbox_findings_flag_the_file_as_blocked(self, capture, wire, tmp_path):
        """
        Behaviour the monitor stopped blocks the cached bytes.
        """
        cache, rec = wire(entry=None)
        rec["sandbox_stage"].value = (
            "[sandbox] signal: tried to get root or kernel access"
        )
        capture(pipeline)
        pipeline.run_pipeline(_args(no_ha=True), _path(tmp_path))

        assert cache.puts[0][1]["blocked"] is True

    def test_clean_run_stays_unblocked(self, capture, wire, tmp_path):
        """
        A sandbox pass without behaviour findings does not block.
        """
        cache, rec = wire(entry=None)
        rec["sandbox_stage"].value = "all good"
        capture(pipeline)
        pipeline.run_pipeline(_args(no_ha=True), _path(tmp_path))

        assert cache.puts[0][1]["blocked"] is False

    def test_virustotal_hit_stops_early(self, capture, wire, tmp_path):
        """
        A VirusTotal detection skips static analysis and the sandbox.
        """
        cache, rec = wire(entry=None)
        rec["run_osint"].value = [
            {"malicious": 20, "suspicious": 0, "undetected": 44},
            "ELF",
            "Trojan.Linux.Agent",
            "trojan",
        ]
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert len(rec["run_ai_assessment"].calls) == 1
        assert rec["run_static_analysis"].calls == []
        assert rec["sandbox_stage"].calls == []
        assert cache.puts[0][1]["osint"].startswith("VirusTotal flagged")

    def test_virustotal_error_is_not_a_flag(self, capture, wire, tmp_path):
        """
        An API error must never block the file like a verdict would.
        """
        cache, rec = wire(entry=None)
        rec["run_osint"].value = ["Error", "rate limit exceeded"]
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        assert len(rec["run_static_analysis"].calls) == 1
        assert len(rec["sandbox_stage"].calls) == 1
        assert set(cache.puts[0][1]["stages"]) == {"static"}
        assert cache.puts[0][1]["blocked"] is False

    def test_virustotal_dict_hit_carries_the_fact(self, capture, wire, tmp_path):
        """
        The ai=True OSINT dict shows the fact panel and stores only osint.
        """
        stats = {"malicious": 20, "suspicious": 0, "undetected": 44}
        cache, rec = wire(entry=None)
        rec["run_osint"].value = [stats, "ELF", "Trojan.Linux.Agent", "trojan"]
        buffer = capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path))

        # The fact sentence lives in the OSINT panel that run_osint
        # printed; the early-stop path shows no second copy of it.
        text = " ".join(buffer.getvalue().split())
        assert "VirusTotal verdict" not in text
        stored = cache.puts[0][1]
        assert stored["stages"] == ["osint"]
        assert "detected it" in stored["osint"]
        assert rec["run_static_analysis"].calls == []
        assert rec["sandbox_stage"].calls == []

    def test_nothing_found_still_shows_an_overview(self, capture, wire, tmp_path):
        """
        A clean file still gets the overview the user decides with.
        """
        cache, rec = wire(entry=None)
        buffer = capture(pipeline)
        pipeline.run_pipeline(_args(no_ha=True), _path(tmp_path))

        assert len(rec["run_ai_assessment"].calls) == 1
        assert rec["run_ai_assessment"].calls[0][1]["title"] == "AI Overview"
        assert "No threats detected" not in buffer.getvalue()
        assert cache.puts[0][1]["ai"] == "AI"

    def test_sample_arguments_reach_the_sandbox(self, capture, wire, tmp_path):
        """
        Flags after the file path are not passed to the sample.
        """
        _, rec = wire(entry=None)
        rec["run_static_analysis"].value = [["Entropy High", "body"]]
        capture(pipeline)
        pipeline.run_pipeline(
            _args(no_ha=True, sample_args=["7", "--no-vt", "x"]), _path(tmp_path)
        )

        _, kwargs = rec["sandbox_stage"].calls[0]
        args, _ = rec["sandbox_stage"].calls[0]
        argv = args[1] if len(args) > 1 else kwargs.get("argv")
        assert argv == ["7", "x"]

    def test_hasher_error_skips_caching(self, capture, wire, tmp_path):
        """
        If the file cannot be hashed the run still proceeds, uncached.
        """
        cache, rec = wire(entry=None, hash_error=OSError("boom"))
        capture(pipeline)
        pipeline.run_pipeline(_args(no_ha=True), _path(tmp_path))

        assert cache.puts == []
        assert len(rec["run_osint"].calls) == 1


class TestNonDetonatable:
    """
    When the host cannot natively execute the file (``can_detonate`` False:
    a document, or a binary for the other OS), every analysis stage still
    runs but the sandbox detonation is skipped. This is what makes the CLI
    analyse PDFs/Office files and foreign-OS binaries instead of aborting.
    """

    def test_fresh_run_analyses_but_skips_detonation(self, capture, wire, tmp_path):
        """
        The scanners and the AI overview run; the sandbox stage does not.
        """
        cache, rec = wire(entry=None)
        rec["run_static_analysis"].value = [["Document: PDF", "body"]]
        capture(pipeline)
        pipeline.run_pipeline(_args(no_ha=True), _path(tmp_path), can_detonate=False)

        assert len(rec["run_static_analysis"].calls) == 1
        assert len(rec["run_ai_assessment"].calls) == 1
        # The detonation never happened ...
        assert rec["sandbox_stage"].calls == []
        # ... and the stored verdict is not a block (static hints never block).
        assert len(cache.puts) == 1
        assert cache.puts[0][1]["blocked"] is False

    def test_cache_hit_does_not_redetonate(self, capture, wire, tmp_path):
        """
        A previously-analysed non-detonatable file serves its facts and stops.
        """
        cache, rec = wire(entry={"stages": ["static"], "file": "old"})
        capture(pipeline)
        pipeline.run_pipeline(_args(), _path(tmp_path), can_detonate=False)

        assert len(rec["show_cache_hit"].calls) == 1
        assert rec["sandbox_stage"].calls == []
        assert cache.puts == []

    def test_background_refuses_when_not_detonatable(self, capture, wire, tmp_path):
        """
        --background only detaches a run; with nothing to execute it refuses.
        """
        cache, rec = wire(entry=None)
        capture(pipeline)
        pipeline.run_pipeline(
            _args(background=True), _path(tmp_path), can_detonate=False
        )

        assert rec["sandbox_stage"].calls == []
        assert cache.puts == []
