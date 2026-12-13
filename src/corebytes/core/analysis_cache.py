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

A corrupt or truncated store fails safe on *reads*: it parses as empty, which
is a cache miss, so the file gets re-analysed rather than served a broken
verdict. A *write* is stricter - it holds an exclusive cross-process lock for
the whole load-modify-save so concurrent writers never drop each other's
entries, and a present-but-unparseable store is copied aside to a
``.corrupt-*`` sidecar before the write so standing blocks are never silently
wiped. Use ``update()`` for a read-modify-write of one entry so the merge is
atomic instead of a racy ``get()`` then ``put()``.
"""

import contextlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

try:
    # POSIX advisory file locking. Absent on Windows, where the context
    # manager below degrades to a best-effort no-op (documented exception to
    # top-level imports: the lock is platform-specific).
    import fcntl
except ImportError:  # pragma: no cover - exercised only on Windows
    fcntl = None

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

    @contextlib.contextmanager
    def _locked(self):
        """
        Hold an exclusive cross-process lock for a read-modify-write.

        Without it, two concurrent writers (e.g. the CLI and the GUI) each
        load the store, add their own entry and write back, so the second
        write silently drops the first writer's entry - including a standing
        block. The lock serialises the whole load-modify-save so no update is
        lost. On a platform without ``fcntl`` it degrades to a no-op rather
        than failing the write.
        """
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=CACHE_MODE_DIR)
        lock_fd = None
        try:
            lock_fd = os.open(
                str(self.path) + ".lock", os.O_CREAT | os.O_RDWR, CACHE_MODE_FILE
            )
            if fcntl is not None:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield
        finally:
            if lock_fd is not None:
                try:
                    if fcntl is not None:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)

    def _preserve_corrupt(self, text: str) -> None:
        """
        Copy a present-but-unparseable store aside before a mutation.

        A mutation that silently treated a corrupt store as empty would
        overwrite it and wipe every standing block with no trace. Preserving
        the bytes to a timestamped ``.corrupt-*`` sidecar keeps the lost
        entries recoverable and makes the event visible (§2.8 fail closed).
        """
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = self.path.with_name(f"{self.path.name}.corrupt-{stamp}")
        try:
            backup.write_text(text, encoding="utf-8")
            os.chmod(backup, CACHE_MODE_FILE)
        except OSError:
            pass

    def _load_for_mutation(self) -> dict[str, Any]:
        """
        Load the store for a read-modify-write, preserving corruption.

        The read path treats a corrupt store as an empty cache miss, which is
        safe for *reads*. A *mutation* must not do the same, because writing
        back would erase the real (possibly block-bearing) contents. A present
        but unparseable file is copied aside first; only then does the
        mutation continue from empty.
        """
        try:
            text = self.path.read_text("utf-8")
        except OSError:
            return {}
        if not text.strip():
            return {}
        try:
            raw = json.loads(text)
        except ValueError:
            self._preserve_corrupt(text)
            return {}
        if not isinstance(raw, dict):
            self._preserve_corrupt(text)
            return {}
        return raw

    def _mutate(self, apply: Callable[[dict[str, Any]], Any]) -> Any:
        """
        Run ``apply`` on the store under the lock and persist the result.

        Args:
            apply: Callback that mutates the loaded dict in place and may
                return a value handed back to the caller.

        Returns:
            Any: Whatever ``apply`` returned.

        """
        with self._locked():
            data = self._load_for_mutation()
            result = apply(data)
            self._save(data)
            return result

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

        A whole-store replace (used by the startup flag repair) is taken under
        the lock so it cannot race a concurrent single-entry ``put``.

        Args:
            data (dict[str, Any]): Complete digest-keyed store to write.

        """
        with self._locked():
            self._save(dict(data))

    def remove(self, digest: str) -> bool:
        """
        Delete one stored result.

        Args:
            digest (str): SHA-256 key of the entry to delete.

        Returns:
            bool: True when an entry was actually removed.

        """

        def _apply(data: dict[str, Any]) -> bool:
            if digest not in data:
                return False
            del data[digest]
            return True

        return self._mutate(_apply)

    def clear(self) -> int:
        """
        Delete every stored result.

        Returns:
            int: Number of entries that were removed.

        """

        def _apply(data: dict[str, Any]) -> int:
            count = len(data)
            data.clear()
            return count

        return self._mutate(_apply)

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

        def _apply(data: dict[str, Any]) -> None:
            data[digest] = {
                "stages": sorted({str(stage) for stage in record.get("stages", [])}),
                "analyzed_at": _timestamp(),
                **record,
            }

        self._mutate(_apply)

    def update(
        self, digest: str, mutate: Callable[[dict[str, Any]], dict[str, Any] | None]
    ) -> None:
        """
        Atomically read-modify-write a single entry under the lock.

        Callers that need to merge into an existing entry (e.g. recording a
        sandbox stop on a cache hit while keeping the earlier analysis stages)
        must not do ``get()`` then ``put()`` as two calls: a concurrent writer
        can slip between them and the merge is lost. ``update`` loads the entry,
        hands its copy to ``mutate`` and stores the returned record, all while
        holding the lock.

        Args:
            digest (str): SHA-256 key of the entry to update.
            mutate: Callback given a copy of the current entry (``{}`` when
                there is none); the dict it returns is stored, normalised like
                ``put``. Returning ``None`` leaves the store unchanged.

        """

        def _apply(data: dict[str, Any]) -> None:
            current = data.get(digest)
            entry = dict(current) if isinstance(current, dict) else {}
            record = mutate(entry)
            if record is None:
                return
            data[digest] = {
                "stages": sorted({str(stage) for stage in record.get("stages", [])}),
                "analyzed_at": _timestamp(),
                **record,
            }

        self._mutate(_apply)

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
