"""
PoC Selftest

Proves the sandbox enforces what the policy promises. Three checks:

    1. benign execution     - /bin/echo runs fine under the policy
    2. network isolation    - outbound connect fails inside net-none
    3. filesystem scoping   - writing outside allowlisted paths fails

Each check prints PASS/FAIL; exit code is 0 only when all pass.
"""

from __future__ import annotations

import sys
from pathlib import Path

from rich.table import Table

from PoC.config.configs import SANDBOX_HOME
from PoC.sandbox.engine import Engine
from PoC.sandbox.policy import Policy, PolicyError

NET_PROBE = (
    "import socket;"
    "s=socket.socket();"
    "s.settimeout(3);"
    "s.connect(('1.1.1.1',80));"
    "print('NETWORK REACHABLE')"
)

FS_PROBE_TARGET = str(Path(SANDBOX_HOME) / "escape-test")
FS_PROBE = f"open({FS_PROBE_TARGET!r},'w').write('x')"


def _check(name: str, expect_success: bool, code: int) -> tuple[str, str]:
    if expect_success:
        passed = code == 0
        detail = "exit 0" if passed else f"unexpected exit {code}"
    else:
        passed = code != 0
        detail = f"blocked (exit {code})" if passed else "NOT blocked!"
    return name, ("PASS" if passed else "FAIL") + f" — {detail}"


def run_selftest(console) -> int:
    """Execute all sandbox enforcement checks."""
    policy = Policy(name="selftest", network="none", timeout=15).expand_paths()
    engine = Engine()
    python = sys.executable

    results: list[tuple[str, str]] = []

    try:
        r1 = engine.run(policy, "/bin/echo", ["sandbox alive"])
        results.append(_check("benign run (/bin/echo)", True, r1.exit_code or 0))
    except FileNotFoundError:
        results.append(("benign run (/bin/echo)", "SKIP — echo not found"))

    SANDBOX_HOME.mkdir(parents=True, exist_ok=True)
    probe = Path(SANDBOX_HOME) / "netprobe.py"
    probe.write_text(NET_PROBE)
    r2 = engine.run(policy, python, [str(probe)])
    results.append(_check("network isolation (connect 1.1.1.1)", False, r2.exit_code or 0))

    escape = Path(SANDBOX_HOME) / "fsprobe.py"
    escape.write_text(FS_PROBE)
    r3 = engine.run(policy, python, [str(escape)])
    results.append(_check(f"filesystem scoping (write {FS_PROBE_TARGET})", False, r3.exit_code or 0))

    table = Table(title="PoC selftest", border_style="magenta")
    table.add_column("check")
    table.add_column("result")
    for name, detail in results:
        table.add_row(name, detail)
    console.print(table)

    return 0 if all("PASS" in d for _, d in results) else 1
