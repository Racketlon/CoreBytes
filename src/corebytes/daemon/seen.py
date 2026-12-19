"""Persistent "already triaged" set for the daemon.

Records the SHA-256 of every file the daemon has triaged so a restart does not
re-notify about files it has already seen. This is the daemon's *own* small
state, kept deliberately separate from the analysis cache: the daemon must never
write a partial entry into the shared cache schema the pipeline owns (CLAUDE.md
invariant 6). Losing this store only risks a duplicate notification - never a
wrong or missing verdict - so every operation fails soft.
"""

import json
import logging
from pathlib import Path

_log = logging.getLogger("corebytes.daemon")


class SeenStore:
    """A small on-disk set of SHA-256 digests the daemon has triaged.

    Loaded once at start and written through on each addition. All I/O is
    best-effort: a missing or corrupt file is treated as "seen nothing", and a
    failed write is logged and ignored.
    """

    def __init__(self, path: Path) -> None:
        """Load the seen set from ``path`` (empty if absent or unreadable).

        Args:
            path (Path): The JSON file backing the set.
        """
        self.path = path
        self._digests: set[str] = self._load()

    def _load(self) -> set[str]:
        """Read the backing file into a set of digests.

        Returns:
            set[str]: The stored digests, or an empty set when the file is
                absent, unreadable or not a JSON list (fail soft).
        """
        try:
            raw = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            return set()
        if isinstance(raw, list):
            return {str(item) for item in raw}
        return set()

    def contains(self, digest: str) -> bool:
        """Report whether ``digest`` has already been triaged.

        Args:
            digest (str): A SHA-256 hex digest.

        Returns:
            bool: True if the digest is in the seen set.
        """
        return digest in self._digests

    def add(self, digest: str) -> None:
        """Record ``digest`` as triaged and persist the set.

        Args:
            digest (str): A SHA-256 hex digest to remember.

        Returns:
            None
        """
        if digest in self._digests:
            return
        self._digests.add(digest)
        self._flush()

    def _flush(self) -> None:
        """Write the set to disk atomically; log and ignore any failure.

        Returns:
            None
        """
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(sorted(self._digests)), "utf-8")
            tmp.replace(self.path)
        except OSError:
            # Best-effort persistence: at worst the daemon re-notifies about a
            # file after a restart; it never affects a verdict.
            _log.warning("could not persist the daemon seen-set to %s", self.path)
