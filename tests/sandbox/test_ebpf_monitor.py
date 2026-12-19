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
        (
            "CB_CONNECT pid=30 uid=33 cgroup=99 comm=implant dst=192.168.56.102 dport=8888",
            "the box opened an outbound network connection (possible C2/exfil/pivot)",
        ),
        (
            "CB_CONNECT pid=31 uid=33 cgroup=99 comm=sh dst=10.10.14.3 dport=4444",
            "the box opened an outbound network connection (possible C2/exfil/pivot)",
        ),
        (
            "CB_EXEC pid=50 uid=33 cgroup=99 comm=sh file=/usr/bin/unshare",
            "ran a namespace/privilege manipulation tool (possible sandbox/kernel escape)",
        ),
        (
            "CB_EXEC pid=51 uid=33 cgroup=99 comm=sh file=/usr/bin/nsenter",
            "ran a namespace/privilege manipulation tool (possible sandbox/kernel escape)",
        ),
        (
            "CB_NS pid=52 uid=1000 cgroup=99 comm=unshare op=unshare ns=user flags=0x10000000",
            "created a new user/mount/pid namespace (kernel privilege-escalation primitive)",
        ),
        (
            "CB_NS pid=53 uid=1000 cgroup=99 comm=sh op=unshare ns=mnt,user flags=0x10020000",
            "created a new user/mount/pid namespace (kernel privilege-escalation primitive)",
        ),
        (
            "CB_NS pid=54 uid=1000 cgroup=99 comm=nsenter op=setns ns= flags=0x0",
            "joined an existing namespace (possible container/sandbox escape attempt)",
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


def test_loopback_connect_is_logged_not_alerted(tmp_path: Path) -> None:
    # A served box talking to loopback (e.g. its own DB) is normal: logged as an
    # event for the record, but it must not raise the egress alert.
    mon, _ = _mon(tmp_path)
    line = "CB_CONNECT pid=40 uid=33 cgroup=99 comm=apache2 dst=127.0.0.1 dport=5432"
    assert mon.consume([line]) == []
    assert mon.evidence.events == 1


def test_bwrap_own_namespace_setup_is_not_an_escape(tmp_path: Path) -> None:
    # The box's own bwrap creates every namespace at startup; that is the box
    # being built, not an escape. The comm!=bwrap guard must let it through
    # unflagged, or every launch would false-positive.
    mon, _ = _mon(tmp_path)
    line = (
        "CB_NS pid=1 uid=1000 cgroup=99 comm=bwrap op=unshare "
        "ns=mnt,uts,ipc,user,pid,net flags=0x7c020000"
    )
    assert mon.consume([line]) == []
    assert mon.evidence.events == 1


def test_net_only_unshare_is_not_flagged(tmp_path: Path) -> None:
    # Creating only a network namespace (no user/mount/pid) is not the
    # fake-root escape primitive, so it is logged but not alerted.
    mon, _ = _mon(tmp_path)
    line = "CB_NS pid=60 uid=1000 cgroup=99 comm=sh op=unshare ns=net flags=0x40000000"
    assert mon.consume([line]) == []
    assert mon.evidence.events == 1


def test_ns_events_are_consumed(tmp_path: Path) -> None:
    # CB_NS is a trusted marker like CB_EXEC/CB_CONNECT and must be processed.
    mon, log = _mon(tmp_path)
    mon.consume(
        [
            "CB_NS pid=61 uid=1000 cgroup=99 comm=unshare op=unshare ns=user flags=0x10000000"
        ]
    )
    assert mon.evidence.events == 1
    assert "EVENT CB_NS" in log.read_text(encoding="utf-8")


def test_connect_events_are_consumed(tmp_path: Path) -> None:
    # CB_CONNECT is a trusted marker like CB_EXEC and must be processed, not
    # dropped as a non-event line.
    mon, log = _mon(tmp_path)
    mon.consume(
        ["CB_CONNECT pid=41 uid=33 cgroup=99 comm=implant dst=8.8.8.8 dport=443"]
    )
    assert mon.evidence.events == 1
    assert "EVENT CB_CONNECT" in log.read_text(encoding="utf-8")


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


def test_contain_fires_once_on_first_finding(tmp_path: Path) -> None:
    # Detect -> contain: the injected action runs exactly once, on the first
    # finding, and the box-stop is recorded in the evidence log.
    calls: list[int] = []
    log = tmp_path / "e.log"
    mon = EbpfIntrusionMonitor(log, clock=lambda: 0.0, contain=lambda: calls.append(1))
    mon.consume([BENIGN_ID, RCE, REVSHELL])  # two findings, one benign
    assert calls == [1]  # fired once, not per finding
    assert "CONTAIN stopped the box" in log.read_text(encoding="utf-8")


def test_contain_not_called_without_a_finding(tmp_path: Path) -> None:
    calls: list[int] = []
    mon = EbpfIntrusionMonitor(
        tmp_path / "e.log", clock=lambda: 0.0, contain=lambda: calls.append(1)
    )
    mon.consume([BENIGN, BENIGN_ID])
    assert calls == []


def test_contain_failure_is_logged_not_raised(tmp_path: Path) -> None:
    # A containment failure must never crash the monitor; evidence keeps flowing.
    def boom() -> None:
        raise OSError("permission denied")

    log = tmp_path / "e.log"
    mon = EbpfIntrusionMonitor(log, clock=lambda: 0.0, contain=boom)
    assert mon.consume([RCE]) != []  # the finding still returns
    assert "CONTAIN-FAILED" in log.read_text(encoding="utf-8")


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
