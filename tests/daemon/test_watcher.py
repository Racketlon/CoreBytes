"""Tests for the daemon's polling folder watcher."""

from corebytes.daemon.watcher import FolderWatcher


def test_detects_new_file_once(tmp_path):
    """A new regular file is reported once, then not again while unchanged."""
    watcher = FolderWatcher((tmp_path,), (".part", ".crdownload"))
    assert watcher.poll() == []  # empty baseline

    sample = tmp_path / "a.bin"
    sample.write_bytes(b"hello")
    assert watcher.poll() == [sample]
    assert watcher.poll() == []  # unchanged -> not reported again


def test_skips_in_progress_downloads(tmp_path):
    """A file with an in-progress suffix is ignored until it is renamed."""
    watcher = FolderWatcher((tmp_path,), (".part", ".crdownload"))
    watcher.poll()

    partial = tmp_path / "big.iso.crdownload"
    partial.write_bytes(b"x")
    assert watcher.poll() == []

    # Once renamed to its final name, it is picked up.
    final = tmp_path / "big.iso"
    partial.rename(final)
    assert watcher.poll() == [final]


def test_skips_symlinks(tmp_path):
    """A symlink is never followed out of the watched folder."""
    target = tmp_path / "real.bin"
    target.write_bytes(b"data")
    watcher = FolderWatcher((tmp_path,), ())
    assert watcher.poll() == [target]

    link = tmp_path / "link.bin"
    link.symlink_to(target)
    assert watcher.poll() == []  # the symlink is skipped


def test_missing_folder_is_tolerated(tmp_path):
    """A watched folder that does not exist yields nothing, no error."""
    watcher = FolderWatcher((tmp_path / "does-not-exist",), ())
    assert watcher.poll() == []
