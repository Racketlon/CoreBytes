"""Tests for the daemon service loop (one poll pass, no blocking)."""

from corebytes.core.analysis_cache import AnalysisCache
from corebytes.daemon import service
from corebytes.daemon.config import DaemonConfig
from corebytes.daemon.seen import SeenStore
from corebytes.daemon.watcher import FolderWatcher


class StubEngine:
    """A stand-in engine whose static stage returns a canned (clean) result."""

    def __init__(self, result):
        self.result = result

    def static_malware_analysis(self, path, ai: bool = False):
        return self.result


def _config(tmp_path, watch) -> DaemonConfig:
    return DaemonConfig(
        watch_folders=(watch,),
        poll_interval=1.0,
        skip_suffixes=(".part",),
        max_triage_bytes=10_000_000,
        seen_path=tmp_path / "seen.json",
    )


def test_poll_once_triages_new_file_and_dedups(tmp_path, monkeypatch):
    """A new file is triaged and announced once; a second pass announces nothing."""
    announced: list[tuple[str, str]] = []
    monkeypatch.setattr(
        service, "notify", lambda title, message: announced.append((title, message))
    )

    watch = tmp_path / "dl"
    watch.mkdir()
    config = _config(tmp_path, watch)
    engine = StubEngine([["Detected OS: ELF Executable"]])
    cache = AnalysisCache(path=tmp_path / "cache.json")
    seen = SeenStore(config.seen_path)
    watcher = FolderWatcher(config.watch_folders, config.skip_suffixes)
    watcher.poll()  # baseline

    sample = watch / "a.bin"
    sample.write_bytes(b"hello world")

    assert service._poll_once(watcher, engine, cache, seen, config) == 1
    assert len(announced) == 1
    assert "a.bin" in announced[0][1]

    # Nothing changed on the next pass -> nothing announced.
    assert service._poll_once(watcher, engine, cache, seen, config) == 0
    assert len(announced) == 1


def test_already_analysed_file_is_not_announced(tmp_path, monkeypatch):
    """A file already in the analysis cache is skipped silently."""
    announced: list[tuple[str, str]] = []
    monkeypatch.setattr(
        service, "notify", lambda title, message: announced.append((title, message))
    )

    watch = tmp_path / "dl"
    watch.mkdir()
    config = _config(tmp_path, watch)
    engine = StubEngine([["Detected OS: ELF"]])
    cache = AnalysisCache(path=tmp_path / "cache.json")
    seen = SeenStore(config.seen_path)
    watcher = FolderWatcher(config.watch_folders, config.skip_suffixes)
    watcher.poll()

    sample = watch / "seen.bin"
    sample.write_bytes(b"already analysed bytes")
    from corebytes.core.analysis_cache import hash_file

    digest, _ = hash_file(sample)
    cache.put(digest, {"stages": ["static"]})

    assert service._poll_once(watcher, engine, cache, seen, config) == 0
    assert announced == []
