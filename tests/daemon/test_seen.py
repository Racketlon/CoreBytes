"""Tests for the daemon's persistent 'already triaged' set."""

from corebytes.daemon.seen import SeenStore


def test_seen_roundtrip_persists(tmp_path):
    """An added digest is remembered and survives a reload."""
    path = tmp_path / "state" / "seen.json"
    store = SeenStore(path)
    assert not store.contains("abc123")

    store.add("abc123")
    assert store.contains("abc123")
    # A fresh store over the same file sees the persisted digest.
    assert SeenStore(path).contains("abc123")


def test_corrupt_or_missing_file_is_empty(tmp_path):
    """A corrupt or absent backing file reads as 'seen nothing' (fail soft)."""
    missing = tmp_path / "nope.json"
    assert not SeenStore(missing).contains("x")

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{ not valid json", "utf-8")
    assert not SeenStore(corrupt).contains("x")
