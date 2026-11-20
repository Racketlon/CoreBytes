"""
Local action log for debugging the desktop app.
"""

import json
from datetime import UTC, datetime

from corebytes.config.configs import GUI_ACTION_LOG_MAX_BYTES, GUI_ACTION_LOG_PATH


def log_action(event: str, **details) -> None:
    """
    Append one action to the local GUI log.

    The log is only a debugging aid on the analyst's machine. Values are
    stored JSON-serialisable so a bad type can never break the UI.

    Args:
        event (str): Short name of what happened, e.g. ``sandbox_start``.
        **details: Context such as target, profile or result summary.


    """
    record = {
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "event": event,
        **details,
    }
    try:
        path = GUI_ACTION_LOG_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > GUI_ACTION_LOG_MAX_BYTES:
            path.rename(path.with_suffix(".log.old"))
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except OSError:
        # Logging must never interrupt an analysis or a sandbox run.
        pass
