"""The honeypot detector for planted decoy files."""

import re

from corebytes.config.configs import TRACE_FILE_SYSCALL_HEAD
from corebytes.monitoring.base import Monitor, MonitorFinding


class HoneypotMonitor(Monitor):
    """
    Trips when a sample touches one of the planted decoy files.

    Canaries are static truth, not a heuristic: inside the sandbox, a
    Documents/ or Photos/ folder that only contains planted decoys has
    no legitimate reader - so a hit is malicious by definition, whatever
    the sample prints or renames. The detector derives its patterns from
    the exact honeypot list the backends module mounts
    (configs.SANDBOX_HONEYPOT_FILES), so what the sample sees and what this
    detector looks for can never drift apart; a contributed OS folder
    reuses the same class with its own list.
    """

    def __init__(self, canaries: list[str]) -> None:
        """
        Store one search pattern per decoy.

        Args:
            canaries (list[str]): Honeypot paths relative to the sandbox
                home ("Documents/invoice_2026_Q4.docx", ...), in the
                shape they appear inside the trace and mount text.
        """
        # The basename is matched inside any quoted path argument of a
        # file syscall: samples may open decoys with relative paths
        # after chdir'ing into their home, and absolute-homes are
        # private anyway, so a hard-coded "/home/corebytes/" prefix
        # would miss those.
        self._patterns: list[re.Pattern[str]] = [
            re.compile(
                # `<syscall>("...path...` with the decoy's basename
                # anywhere inside the quoted path (samples may open
                # decoys with relative paths after chdir'ing into their
                # home, and absolute-homes are private anyway, so a
                # hard-coded "/home/corebytes/" prefix would miss
                # those). The head comes from configs.TRACE_FILE_SYSCALLS /
                # TRACE_FILE_SYSCALL_HEAD, so extending there tunes this
                # detector without touching the monitor.
                TRACE_FILE_SYSCALL_HEAD
                + r'[^"\n]*"[^"\n]*'
                + re.escape(honeypot.rsplit("/", 1)[-1]),
                re.IGNORECASE,
            )
            for honeypot in canaries
        ]
        self._folders = {honeypot.split("/")[0] for honeypot in canaries}

    def scan(self, tail: str) -> MonitorFinding | None:
        """
        Report a hit when a file syscall opens a decoy path.

        Args:
            tail (str): The most recent evidence text (sample output
                plus, when the trace flag is on, strace syscall lines).

        Returns:
            MonitorFinding | None: A plain-language finding naming the
                decoy, or None while the tail stays honeypot-free.
        """
        for pattern in self._patterns:
            match = pattern.search(tail)
            if match is not None:
                folder = ", ".join(sorted(self._folders))
                return MonitorFinding(
                    reason=(
                        f"opened one of the planted decoy files ({folder}) - "
                        "nothing real is stored there"
                    ),
                    matched=match.group(0),
                )
        return None
