"""Polling folder watcher for the daemon.

A dependency-free, cross-platform watcher: each :meth:`FolderWatcher.poll`
compares the current regular files in the watched folders against the previous
poll and returns the ones that are new or have changed (by modification time and
size). Polling avoids a platform-specific inotify/ReadDirectoryChangesW
dependency for the first increment; a new or changed file is picked up within
one poll interval.

The watcher only ever *reads* directory metadata. It skips symlinks (so it never
follows a link out of the watched folder) and in-progress downloads, and
tolerates a folder that does not exist or races away between calls.
"""

from pathlib import Path


class FolderWatcher:
    """Tracks the regular files in a set of folders and reports changes.

    The first :meth:`poll` after construction returns every current file (there
    is no prior state to compare against); the service calls it once to
    *baseline* the folders so the daemon reacts only to files that appear after
    it starts.
    """

    def __init__(
        self, folders: tuple[Path, ...], skip_suffixes: tuple[str, ...]
    ) -> None:
        """Create a watcher over ``folders``.

        Args:
            folders (tuple[Path, ...]): Directories to poll.
            skip_suffixes (tuple[str, ...]): Lowercase filename suffixes to
                ignore (partial downloads).
        """
        self.folders = folders
        self.skip_suffixes = skip_suffixes
        # path -> (mtime, size) seen at the last poll.
        self._state: dict[Path, tuple[float, int]] = {}

    def poll(self) -> list[Path]:
        """Return the regular files that are new or changed since the last poll.

        Summary:
            Walks each watched folder (one level deep), skipping directories,
            symlinks and in-progress downloads, and reports a file whose
            (mtime, size) differs from what the previous poll recorded.

        Returns:
            list[Path]: The changed files, in folder-then-name order. Empty when
                nothing changed or every folder is unreadable.
        """
        changed: list[Path] = []
        for folder in self.folders:
            try:
                entries = sorted(folder.iterdir())
            except OSError:
                # Folder missing or unreadable this tick; try again next poll.
                continue
            for entry in entries:
                key = self._file_key(entry)
                if key is None:
                    continue
                if self._state.get(entry) != key:
                    self._state[entry] = key
                    changed.append(entry)
        return changed

    def _file_key(self, entry: Path) -> tuple[float, int] | None:
        """Return the (mtime, size) key for a watchable file, or None to skip it.

        Args:
            entry (Path): A directory entry.

        Returns:
            tuple[float, int] | None: ``(mtime, size)`` for a regular,
                non-symlink file with a non-skipped suffix; otherwise None.
        """
        try:
            # is_symlink first: skip links so the watcher never follows one out
            # of the watched folder, and is_file() (which follows links) can't
            # pull in a target elsewhere.
            if entry.is_symlink() or not entry.is_file():
                return None
            if any(entry.name.lower().endswith(s) for s in self.skip_suffixes):
                return None
            stat = entry.stat()
        except OSError:
            return None
        return (stat.st_mtime, stat.st_size)
