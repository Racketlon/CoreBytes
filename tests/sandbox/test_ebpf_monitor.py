"""Tests for the eBPF intrusion monitor (monitoring.ebpf_monitor).

The event-scanning core is pure (it takes already-read ``CB_EXEC`` lines), so
the intrusion rules, the alerting and the evidence log are all exercised on the
host without the kernel tracer. The live launch is validated in the lab.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from corebytes.monitoring.ebpf_monitor import (
    EbpfIntrusionMonitor,
    cgroup_id_for_path,
)


def _mon(tmp_path: Path) -> tuple[EbpfIntrusionMonitor, Path]:
    log = tmp_path / "evidence.log"
    # A fixed clock keeps the timestamps deterministic for log assertions.
    return EbpfIntrusionMonitor(log, clock=lambda: 0.0), log


# --------------------------------------------------------------------------- #
# The intrusion rules
# --------------------------------------------------------------------------- #

RCE = "CB_EXEC pid=11 uid=33 cgroup=99 comm=apache2 file=/bin/sh"
REVSHELL = "CB_EXEC pid=12 uid=33 cgroup=99 comm=sh file=/usr/bin/nc"
LINPEAS = "CB_EXEC pid=13 uid=33 cgroup=99 comm=bash file=/tmp/linpeas.sh"
SUDO = "CB_EXEC pid=14 uid=33 cgroup=99 comm=bash file=/usr/bin/sudo"
GCC = "CB_EXEC pid=15 uid=33 cgroup=99 comm=bash file=/usr/bin/gcc"
WGET = "CB_EXEC pid=16 uid=33 cgroup=99 comm=bash file=/usr/bin/wget"
BENIGN = "CB_EXEC pid=17 uid=33 cgroup=99 comm=apache2 file=/usr/sbin/apache2"
BENIGN_ID = "CB_EXEC pid=18 uid=33 cgroup=99 comm=bash file=/usr/bin/id"


@pytest.mark.parametrize(
    "line, expect",
    [
        (RCE, "a web/service process spawned a shell (likely remote code execution)"),
        (REVSHELL, "launched a networking tool often used for a reverse shell"),
        (LINPEAS, "ran a privilege-escalation reconnaissance tool"),
        (SUDO, "attempted a privilege escalation (sudo/su/pkexec)"),
        (GCC, "invoked a compiler inside the box (possible local exploit build)"),
        (WGET, "fetched content with wget/curl inside the box"),
        (
            "CB_EXEC pid=20 uid=33 cgroup=99 comm=sh file=/tmp/implant",
            "executed a binary from a writable temp path (dropper/implant)",
        ),
        (
            "CB_EXEC pid=21 uid=33 cgroup=99 comm=sh file=/dev/shm/ligolo-agent",
            "executed a binary from a writable temp path (dropper/implant)",
        ),
    ],
)
def test_intrusion_lines_alert(tmp_path: Path, line: str, expect: str) -> None:
    mon, _ = _mon(tmp_path)
    found = mon.consume([line])
    assert [f.reason for f in found] == [expect]


@pytest.mark.parametrize("line", [BENIGN, BENIGN_ID])
def test_benign_lines_do_not_alert(tmp_path: Path, line: str) -> None:
    mon, _ = _mon(tmp_path)
    assert mon.consume([line]) == []
    # ...but they are still recorded as events (evidence of what ran).
    assert mon.evidence.events == 1
    assert not mon.evidence.alerts


def test_apache_running_itself_is_not_a_shell(tmp_path: Path) -> None:
    # Regression: the RCE rule must not fire on the service's own re-exec.
    mon, _ = _mon(tmp_path)
    assert mon.consume([BENIGN]) == []


# --------------------------------------------------------------------------- #
# Trust: only the tracer's own marked lines count
# --------------------------------------------------------------------------- #


def test_non_event_lines_ignored(tmp_path: Path) -> None:
    mon, _ = _mon(tmp_path)
    # A line a sample could print to its own stdout is not a CB_EXEC marker and
    # must never be scanned or counted (invariant 3).
    forged = "apache2 file=/bin/sh pretending to be an event"
    assert mon.consume([forged]) == []
    assert mon.evidence.events == 0


# --------------------------------------------------------------------------- #
# Evidence log
# --------------------------------------------------------------------------- #


def test_evidence_log_records_events_and_alerts(tmp_path: Path) -> None:
    mon, log = _mon(tmp_path)
    mon.consume([BENIGN_ID, RCE])
    text = log.read_text(encoding="utf-8")
    # Both events are logged; the RCE line also gets an ALERT line.
    assert "EVENT CB_EXEC pid=18" in text
    assert "EVENT CB_EXEC pid=11" in text
    assert "ALERT a web/service process spawned a shell" in text
    # The benign line produced no ALERT.
    assert text.count("ALERT") == 1
    # Timestamps use the injected clock (epoch 0).
    assert "1970-01-01T00:00:00Z EVENT" in text


def test_notifier_called_on_alert(tmp_path: Path) -> None:
    seen: list[str] = []
    log = tmp_path / "e.log"
    mon = EbpfIntrusionMonitor(
        log, clock=lambda: 0.0, notifier=lambda f, line: seen.append(f.reason)
    )
    mon.consume([BENIGN_ID, REVSHELL])
    assert seen == ["launched a networking tool often used for a reverse shell"]


def test_summary_counts(tmp_path: Path) -> None:
    mon, log = _mon(tmp_path)
    mon.consume([BENIGN_ID, RCE, GCC])
    mon._summary()  # normally called by run()
    text = log.read_text(encoding="utf-8")
    assert "SUMMARY events=3 alerts=2 binaries=3" in text


# --------------------------------------------------------------------------- #
# Scoping and fail-closed
# --------------------------------------------------------------------------- #


def test_cgroup_id_is_the_directory_inode(tmp_path: Path) -> None:
    d = tmp_path / "corebytes.slice" / "run-01"
    d.mkdir(parents=True)
    assert cgroup_id_for_path(d) == d.stat().st_ino


def test_run_refuses_unscoped_cgroup(tmp_path: Path) -> None:
    mon, _ = _mon(tmp_path)
    # cgroup_id 0 would trace the whole host; must fail closed.
    with pytest.raises(ValueError):
        mon.run(0, ["/bin/true"])
