"""Best-effort desktop notification for the daemon.

A triage result is surfaced to the human, who decides what to do (CLAUDE.md
invariants 3, 4). Notification is best-effort: if no desktop notifier is
available the message is logged instead, and a notifier that errors never
propagates - a background service must not die because a toast failed.
"""

import logging
import shutil
import subprocess

_log = logging.getLogger("corebytes.daemon")

# How long to wait for the notifier before giving up (it must not block the
# poll loop).
_NOTIFY_TIMEOUT_SECONDS = 5


def notify(title: str, message: str) -> None:
    """Show a desktop notification, or log it when none is available.

    Summary:
        Uses ``notify-send`` when present (Linux desktops). ``title`` and
        ``message`` are passed as separate argv elements, never through a shell,
        so a crafted file name in ``message`` cannot be interpreted as an option
        or a command.

    Args:
        title (str): The notification summary (a fixed CoreBytes string).
        message (str): The body; may contain a file name from a watched folder.

    Returns:
        None
    """
    notifier = shutil.which("notify-send")
    if notifier is not None:
        try:
            # --app-name is an option; title and message are positionals, so a
            # message that starts with '-' is still treated as the body, not a
            # flag (argv, no shell).
            subprocess.run(
                [notifier, "--app-name=CoreBytes", title, message],
                check=False,
                timeout=_NOTIFY_TIMEOUT_SECONDS,
            )
            return
        except (OSError, subprocess.SubprocessError):
            # Fall through to logging; the service keeps running regardless.
            pass
    _log.info("%s - %s", title, message)
