"""
Analysis cache: skip re-scanning a file CoreBytes already looked at.

The analysis pipeline is a pure function of the file bytes - the same SHA-256
produces the same verdict - so a second run of an unchanged file only has to
show the stored result and detonate the sample.

Only SHA-256 is used as the key. MD5 and SHA-1 collisions are practical, so a
weaker digest would let an attacker craft a file that inherits another entry's
cached verdict; SHA-256 collisions are not something a sample author can aim at.

Two properties keep the store honest:

* ``stages`` - an entry may only answer a request it actually covered. A result
  written by a ``--no-vt`` run never satisfies a run that wants VirusTotal, so
  a shallow analysis can never be passed off as a deep one. Volatile states
  never claim a stage at all: a Hybrid Analysis Timeout (a pending job
  server-side) or a VirusTotal "No Internet"/"Unknown or Unseen" answer are
  re-checked next run instead of being served forever.
* ``blocked`` - the one exception to stage coverage: a file the scanners
  flagged is refused no matter which stages this invocation asks for. The
  flag, not the stage list, decided its fate, so an OSINT-only entry still
  recalls on a later ``--no-vt`` run instead of quietly going through
  VirusTotal again. ``--no-cache`` is the explicit way out for a fresh look.
* ``0600`` - the file lives under ``~/.corebytes`` and is only readable by the
  invoking user; somebody who could already rewrite it could already run code.

A corrupt or truncated store fails safe: it parses as empty, which is a cache
miss, so the file gets re-analysed rather than served a broken verdict.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from corebytes.config.configs import CACHE_DEFAULT_PATH
from corebytes.config.constants import CACHE_MODE_DIR, CACHE_MODE_FILE
from corebytes.utils.hashing import Hashing


def hash_file(path: Path | str) -> tuple[str, int]:
    """
    Compute the SHA-256 of a file with the shared utils hasher.

    Args:
        path (Path | str): File to digest.

    Returns:
        tuple[str, int]: The hex digest and the size in bytes.

    Raises:
        OSError: If the file cannot be read.

    """
    digest = Hashing().get_sha256_sum(Path(path))
    return digest, os.path.getsize(path)


def _timestamp() -> str:
    """
    Return the current UTC time as a readable string for cache entries.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class AnalysisCache:
    """
    SHA-256 keyed store of previous analysis results.
    """

    def __init__(self, path: Path = CACHE_DEFAULT_PATH) -> None:
        """
        Open (or create on first write) the cache store at ``path``.

        Args:
            path (Path): Location of the JSON store.

        """
        self.path = path

    def _load(self) -> dict[str, Any]:
        """
        Read the whole store from disk.

        Returns:
            dict[str, Any]: The parsed store. Anything unreadable, or that is
                not a JSON object, parses as an empty cache (a safe miss).

        """
        try:
            raw = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            return {}
        return raw if isinstance(raw, dict) else {}

    def entries(self) -> dict[str, Any]:
        """
        Return the whole store for inspection.

        Returns:
            dict[str, Any]: Digest-keyed entries. A corrupt or missing store
                reads as empty, the same safe miss the lookup path uses.

        """
        return self._load()

    def save(self, data: dict[str, Any]) -> None:
        """
        Persist a whole store with the same safe write rules as ``put``.

        Args:
            data (dict[str, Any]): Complete digest-keyed store to write.


        """
        self._save(data)

    def remove(self, digest: str) -> bool:
        """
        Delete one stored result.

        Args:
            digest (str): SHA-256 key of the entry to delete.

        Returns:
            bool: True when an entry was actually removed.

        """
        data = self._load()
        if digest not in data:
            return False
        del data[digest]
        self._save(data)
        return True

    def clear(self) -> int:
        """
        Delete every stored result.

        Returns:
            int: Number of entries that were removed.

        """
        count = len(self._load())
        self._save({})
        return count

    def get(self, digest: str, want: Iterable[str]) -> dict[str, Any] | None:
        """
        Look up a previous analysis for ``digest``.

        Args:
            digest (str): SHA-256 hex digest of the file being analysed.
            want (Iterable[str]): Stages this run requires.

        Returns:
            dict[str, Any] | None: The stored entry, or None when there is
                no entry, it does not cover every wanted stage, or it is
                not a stored dict at all. A blocked entry is returned
                regardless of coverage: the flag already decided the fate
                of these bytes.

        """
        entry = self._load().get(digest)
        if not isinstance(entry, dict):
            return None
        if entry.get("blocked"):
            # Stage coverage would reject a VT-flagged entry forever, because
            # flagged files stop before static/dynamic ever run - that is
            # exactly how they were built. The refusal is the stored result,
            # so these bytes are blocked for any invocation, even --no-vt;
            # --no-cache is the explicit escape hatch for a fresh analysis.
            return entry
        covered = set(entry.get("stages") or [])
        if not set(want) <= covered:
            return None
        return entry

    def put(self, digest: str, record: dict[str, Any]) -> None:
        """
        Store (or replace) the analysis of one file.

        Args:
            digest (str): SHA-256 hex digest of the analysed bytes.
            record (dict[str, Any]): Result payload. Its ``stages`` list is
                normalised and sorted so cache hits compare cleanly.

        """
        data = self._load()
        data[digest] = {
            "stages": sorted({str(stage) for stage in record.get("stages", [])}),
            "analyzed_at": _timestamp(),
            **record,
        }
        self._save(data)

    def _save(self, data: dict[str, Any]) -> None:
        """
        Write the whole store atomically with owner-only permissions.

        Args:
            data (dict[str, Any]): The complete store to persist.

        """
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=CACHE_MODE_DIR)
        try:
            os.chmod(self.path.parent, CACHE_MODE_DIR)
        except OSError:
            pass

        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
            os.chmod(tmp, CACHE_MODE_FILE)
            os.replace(tmp, self.path)
        except OSError:
            # A cache that cannot be written costs only a re-scan next time.
            try:
                tmp.unlink()
            except OSError:
                pass
