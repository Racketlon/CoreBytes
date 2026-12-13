"""
Tests for the analysis cache lookup rules.
These run against a real ``AnalysisCache`` at a temporary path, so the
stage-coverage rule and the blocked-entry recall are verified on disk,
not through wired mocks.
"""

from pathlib import Path

from corebytes.core.analysis_cache import AnalysisCache


class TestCacheGet:
    """
    Tests for AnalysisCache.get.
    """

    def test_entry_must_cover_every_wanted_stage(self, tmp_path: Path) -> None:
        """
        A shallow entry answers only runs that want no more.
        """
        cache = AnalysisCache(tmp_path / "cache.json")
        cache.put("h1", {"stages": ["osint"], "file": "x"})

        assert cache.get("h1", ["osint"]) is not None
        assert cache.get("h1", ["osint", "static"]) is None

    def test_blocked_entry_recalls_regardless_of_wanted_stages(
        self, tmp_path: Path
    ) -> None:
        """
        A flagged file is refused on any invocation.
        A VT-flagged file stops before static/dynamic ever run, so its
        entry can never satisfy full stage coverage; the flag itself is
        the stored verdict and must recall on every later run.
        """
        cache = AnalysisCache(tmp_path / "cache.json")
        cache.put(
            "h2",
            {
                "stages": ["osint"],
                "blocked": True,
                "osint": "VirusTotal flagged this file as malicious",
            },
        )

        entry = cache.get("h2", ["osint", "static", "dynamic"])
        assert entry is not None
        assert entry["blocked"] is True
        assert entry["osint"].startswith("VirusTotal flagged")

    def test_unknown_digest_misses(self, tmp_path: Path) -> None:
        """
        A digest that was never stored is a miss.
        """
        cache = AnalysisCache(tmp_path / "cache.json")
        assert cache.get("nothing", ["static"]) is None

    def test_corrupt_store_fails_safe(self, tmp_path: Path) -> None:
        """
        An unreadable store parses as empty, which is a safe miss.
        """
        path = tmp_path / "cache.json"
        path.write_text("{not json")
        cache = AnalysisCache(path)
        assert cache.get("h3", ["static"]) is None


class TestCacheWriteIntegrity:
    """
    Finding #28: concurrent or corrupt writes must not lose standing blocks.
    """

    def test_concurrent_puts_do_not_lose_blocks(self, tmp_path: Path) -> None:
        # Many writers race to add distinct blocked entries. Without a lock
        # the load-modify-save interleaves and most entries are lost; the
        # cross-process lock must let every block survive.
        import threading

        path = tmp_path / "cache.json"
        count = 40
        barrier = threading.Barrier(count)

        def writer(i: int) -> None:
            barrier.wait()
            AnalysisCache(path).put(f"{i:064d}", {"blocked": True, "file": f"f{i}"})

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert len(AnalysisCache(path).entries()) == count

    def test_mutation_preserves_a_corrupt_store(self, tmp_path: Path) -> None:
        # A present-but-unparseable store must be copied aside before a write,
        # never silently overwritten (which would wipe standing blocks).
        path = tmp_path / "cache.json"
        path.write_text("{ this is corrupt and holds blocks", encoding="utf-8")
        cache = AnalysisCache(path)
        cache.put("a" * 64, {"blocked": True, "file": "new.exe"})

        backups = list(tmp_path.glob("cache.json.corrupt-*"))
        assert backups, "corrupt store was not preserved before overwriting"
        assert "corrupt and holds blocks" in backups[0].read_text("utf-8")
        assert cache.get("a" * 64, ()) is not None

    def test_update_merges_atomically_without_dropping_stages(
        self, tmp_path: Path
    ) -> None:
        # update() merges a block into an existing entry while keeping its
        # earlier stages, in one locked read-modify-write.
        path = tmp_path / "cache.json"
        cache = AnalysisCache(path)
        cache.put("b" * 64, {"stages": ["osint", "static"], "file": "s", "osint": "x"})

        def _merge(entry: dict) -> dict:
            stages = set(entry.get("stages") or [])
            stages.add("sandbox")
            entry.update(
                {"stages": sorted(stages), "blocked": True, "sandbox": ["hit"]}
            )
            return entry

        cache.update("b" * 64, _merge)
        stored = cache.entries()["b" * 64]
        assert stored["blocked"] is True
        assert stored["sandbox"] == ["hit"]
        assert set(stored["stages"]) == {"osint", "static", "sandbox"}
        assert stored["osint"] == "x"
