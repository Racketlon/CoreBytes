"""
CLI Access Module

The human verification gate. It is raised only when the network-facing
stages (VirusTotal OSINT and Hybrid Analysis) are switched off, because
that is a security-relevant choice a script could otherwise make quietly.

The challenge itself lives in corebytes.security.human_gate; this module
only turns a failed challenge into a panel and an exit code.
"""

import sys

from rich.panel import Panel
from rich.text import Text

from corebytes.cli.context import console
from corebytes.security import HumanGateError, require_human


def human_gate() -> None:
    """
    Require an interactive human challenge before running with stages skipped.

    VirusTotal OSINT and Hybrid Analysis are the network-facing security
    stages, so turning them off is a security decision rather than a
    routine flag - the kind of thing a script driving CoreBytes would do to
    avoid the reputation lookups. The challenge is raised only on those
    runs; a normal run with both stages active needs no gate. Exits with
    status 2 when the challenge fails.

    """
    try:
        require_human()
    except HumanGateError as exc:
        console.print(
            Panel(
                Text(str(exc), style="red"),
                title="Access denied",
                border_style="red",
            )
        )
        sys.exit(2)
