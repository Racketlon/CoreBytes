"""The app-box status registry.

Every app box carries two **separate** states that must never be conflated
(CLAUDE.md §9): whether it has successfully *launched* its app, and whether its
*isolation has been tested*. A box that merely starts an app is not a box whose
confinement has been verified, and presenting the first as the second would be a
false safety claim. This registry stores the two as independent fields and never
derives one from the other.

State is persisted per box under ``BOXES_DIR/<name>/status.json`` (the box's own
small state, next to its persistent home), separate from the analysis cache and
from the profile itself. Loads are fail-soft: a missing or corrupt file reads as
"nothing known yet", never as "verified".
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

from corebytes.config.constants import BOXES_DIR


@dataclass(frozen=True)
class BoxStatus:
    """The two independent states of one app box.

    Attributes:
        name (str): The box (profile) name.
        launched (bool): True once the box has started its app at least once.
        isolation_tested (bool): True once the box's isolation has been tested.
            Independent of ``launched``: a box can launch without ever having
            been isolation-tested, and that gap is the point of two fields.
        last_launched (float | None): Unix time of the last successful launch,
            or None.
        isolation_note (str | None): A short note about the isolation test
            (what was checked / why it failed), or None.
    """

    name: str
    launched: bool = False
    isolation_tested: bool = False
    last_launched: float | None = None
    isolation_note: str | None = None


class BoxRegistry:
    """Reads and writes per-box status under a boxes root.

    The root is injected so tests use a temp directory instead of the real
    ``~/.corebytes/boxes``.
    """

    def __init__(self, root: Path = BOXES_DIR) -> None:
        """Create a registry rooted at `root`.

        Args:
            root (Path): The boxes directory. Defaults to ``BOXES_DIR``.

        Returns:
            None.
        """
        self._root = root

    def status(self, name: str) -> BoxStatus:
        """Return the stored status for a box, or a blank one.

        Args:
            name (str): The box name.

        Returns:
            BoxStatus: The persisted status, or a default (nothing known) status
            if the box has no file or the file is unreadable/corrupt. A corrupt
            file never reads as launched or isolation-tested (fail closed).
        """
        path = self._status_path(name)
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            return BoxStatus(name=name)
        if not isinstance(data, dict):
            return BoxStatus(name=name)
        return BoxStatus(
            name=name,
            launched=bool(data.get("launched", False)),
            isolation_tested=bool(data.get("isolation_tested", False)),
            last_launched=_opt_float(data.get("last_launched")),
            isolation_note=_opt_str(data.get("isolation_note")),
        )

    def record_launch(self, name: str, when: float | None = None) -> BoxStatus:
        """Mark that a box launched its app, preserving its isolation state.

        Args:
            name (str): The box name.
            when (float | None): Launch time; defaults to now.

        Returns:
            BoxStatus: The updated status.
        """
        current = self.status(name)
        updated = BoxStatus(
            name=name,
            launched=True,
            # Launching tells us nothing about isolation, so carry that field
            # through unchanged - never flip it on from a launch.
            isolation_tested=current.isolation_tested,
            last_launched=when if when is not None else time.time(),
            isolation_note=current.isolation_note,
        )
        self._write(updated)
        return updated

    def record_isolation(
        self, name: str, tested: bool, note: str | None = None
    ) -> BoxStatus:
        """Record the result of an isolation test, preserving launch state.

        Args:
            name (str): The box name.
            tested (bool): Whether the isolation test passed.
            note (str | None): A short explanation (optional).

        Returns:
            BoxStatus: The updated status.
        """
        current = self.status(name)
        updated = BoxStatus(
            name=name,
            launched=current.launched,
            isolation_tested=tested,
            last_launched=current.last_launched,
            isolation_note=note,
        )
        self._write(updated)
        return updated

    def all(self) -> list[BoxStatus]:
        """List the status of every box with a directory under the root.

        Returns:
            list[BoxStatus]: One entry per box directory, sorted by name. An
            unreadable root yields an empty list.
        """
        try:
            names = sorted(
                entry.name for entry in self._root.iterdir() if entry.is_dir()
            )
        except OSError:
            return []
        return [self.status(name) for name in names]

    def _status_path(self, name: str) -> Path:
        """Return the status file path for a box."""
        return self._root / name / "status.json"

    def _write(self, status: BoxStatus) -> None:
        """Persist a status atomically (tmp file then replace).

        Args:
            status (BoxStatus): The status to write.

        Returns:
            None.
        """
        path = self._status_path(status.name)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "launched": status.launched,
            "isolation_tested": status.isolation_tested,
            "last_launched": status.last_launched,
            "isolation_note": status.isolation_note,
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2))
        tmp.replace(path)


def _opt_float(value: object) -> float | None:
    """Coerce a stored value to float, or None if it is not a number."""
    return float(value) if isinstance(value, (int, float)) else None


def _opt_str(value: object) -> str | None:
    """Return a stored value if it is a string, else None."""
    return value if isinstance(value, str) else None
