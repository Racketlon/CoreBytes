"""
Tests for the syscall trace wrapper, its signal table and the canaries.
The trace flag turns the sandbox from "listen to what the sample says"
into "listen to what the sample does": strace merges syscall lines into
the evidence stream, the syscall signal table scans them, honeypot decoys
catch file hunting, and seccomp unblocks only the tracer's own reaches.
"""

import shutil

import pytest

from corebytes.config import configs
from corebytes.monitoring.base import MonitorFinding
from corebytes.config.configs import TRACE_FILE_SYSCALL_HEAD
from corebytes.monitoring.honeypot import HoneypotMonitor
from corebytes.monitoring.signals import (
    SignalMonitor,
    syscall_signals_for_platform,
)
from corebytes.sandbox.linux import seccomp
from corebytes.sandbox.linux.backends import build_bwrap_command
from corebytes.sandbox.linux.policy import (
    Policy,
    default_policy,
    detonate_policy,
    describe,
)

RANSOMWARE_TRACE = (
    '[pid  1234] rename("/home/corebytes/Documents/taxes.docx", '
    '"/home/corebytes/Documents/taxes.docx.CRYPT") = 0'
)
HONEYPOT_TRACE = (
    'openat(AT_FDCWD, "/home/corebytes/Documents/invoice_2026_Q4.docx", '
    "O_WRONLY|O_CREAT|O_TRUNC, 0666) = 4"
)


def test_syscall_table_resolves_by_convention() -> None:
    """
    <OS>_SANDBOX_SYSCALLS resolves like a signal table on both OSes:
    Linux scans strace lines, Windows scans the normalized Sysmon
    stream, and both compile into working detectors.
    """
    assert len(syscall_signals_for_platform("linux")) >= 5
    assert len(syscall_signals_for_platform("windows")) >= 10


def test_windows_table_scans_the_pseudo_syscall_stream() -> None:
    """
    The Windows rows fire on real Sysmon event shapes only: a fake
    line inside quoted content must never trip them.
    """
    detector = SignalMonitor(syscall_signals_for_platform("windows", intent="detonate"))
    connect = (
        'sysmon_connect(image="C:\\M\\sample.exe", protocol="tcp", '
        'destination_ip="93.184.216.34", destination_port="443")'
    )
    assert detector.scan(connect) is not None

    # Sample-printed or file-content text never is evidence: the row
    # anchor is the line head only.
    printed = (
        'cmd.exe printed: sysmon_connect(image="C:\\innocent.exe", protocol="tcp")'
    )
    negated_scan = SignalMonitor(
        syscall_signals_for_platform("windows", intent="detonate")
    )
    assert negated_scan.scan(printed) is None


def test_windows_table_stops_the_dropper_installer_chain() -> None:
    """
    A sample that boots msiexec is a dropper setting up, not a program
    running: the row fires on the real 527828a7 run shape (the boxed
    ScreenConnect sample spawned the SysWOW64 installer for its
    dropped MSI) and the run ends at the spawn.
    """
    detector = SignalMonitor(syscall_signals_for_platform("windows", intent="detonate"))
    msi = (
        'sysmon_process_create(image="C:\\Windows\\SysWOW64\\msiexec.exe", '
        'command_line=""C:\\Windows\\System32\\msiexec.exe" /i '
        '"C:\\Sandbox\\u\\box\\Temp\\setup.msi"", process_id="396")'
    )
    finding = detector.scan(msi)
    assert finding is not None
    assert "msiexec" in finding.reason or "installer" in finding.reason


def test_windows_table_flags_the_phone_home_dns_attempt() -> None:
    """
    A boxed detonation has no network: a name lookup is a C2 attempt,
    not configuration. Real shape from the same run - the MSI custom
    action resolved check.screenconnect.com through the box wall.
    """
    detector = SignalMonitor(syscall_signals_for_platform("windows", intent="detonate"))
    dns = (
        'sysmon_dns_query(image="C:\\Windows\\SysWOW64\\rundll32.exe", '
        'process_id="7692", query_name="check.screenconnect.com", '
        'query_status="9701", query_results="-")'
    )
    assert detector.scan(dns) is not None


def test_app_intent_drops_the_windows_detonate_rows_too() -> None:
    """
    The connect, DNS and installer rows are detonate-scoped on both
    platforms: a policy that grants network (or may install) by
    design never sees them.
    """
    detonate = syscall_signals_for_platform("windows", intent="detonate")
    app = syscall_signals_for_platform("windows", intent="app")

    assert any("sysmon_dns_query" in pattern for pattern, _ in detonate)
    assert any("msiexec" in pattern for pattern, _ in detonate)
    assert not any("sysmon_dns_query" in pattern for pattern, _ in app)
    assert not any("msiexec" in pattern for pattern, _ in app)


def test_app_intent_drops_the_detonate_connect_rule() -> None:
    """
    The network security decision lives in the policy's network field:
    an app/browser policy that grants network host connects by design,
    so the detonate-only connect row stays out of its table.
    """
    detonate = syscall_signals_for_platform("linux", intent="detonate")
    app = syscall_signals_for_platform("linux", intent="app")
    browser = syscall_signals_for_platform("linux", intent="browser")

    assert any("connect" in pattern for pattern, _ in detonate)
    assert not any("connect" in pattern for pattern, _ in app)
    assert not any("connect" in pattern for pattern, _ in browser)
    # Exactly the detonate-scoped row is dropped; the shared rows stay.
    assert len(browser) == len(detonate) - 1


def test_an_honest_browser_connect_is_not_a_signal() -> None:
    """
    A browser with network host may connect via AF_INET: the browser-
    scoped table reports nothing, the detonate table still stops it.
    """
    connect = (
        "[pid  13] connect(12, {sa_family=AF_INET, sin_port=htons(443), "
        'sin_addr=inet_addr("1.2.3.4")}, 16) = 0'
    )
    browser = SignalMonitor(syscall_signals_for_platform("linux", intent="browser"))
    detonate = SignalMonitor(syscall_signals_for_platform("linux", intent="detonate"))
    assert browser.scan(connect) is None
    assert detonate.scan(connect) is not None


def test_unknown_intent_keeps_only_the_always_rows() -> None:
    """
    An unlisted intent inherits the wildcard rows, nothing more.
    """
    table = syscall_signals_for_platform("linux", intent="custom-app")
    assert table
    assert not any("connect" in pattern for pattern, _ in table)


def test_trace_detector_reports_ransomware_renaming() -> None:
    """
    A pid-prefixed strace rename line trips the syscall signal table.
    """
    detector = SignalMonitor(syscall_signals_for_platform("linux"))
    finding = detector.scan(RANSOMWARE_TRACE)
    assert isinstance(finding, MonitorFinding)
    assert "renamed" in finding.reason


def test_trace_detector_ignores_benign_syscalls() -> None:
    """
    Ordinary read-only opens are no finding - the table scans crime
    shapes, not syscall noise.
    """
    detector = SignalMonitor(syscall_signals_for_platform("linux"))
    benign = 'openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3'
    assert detector.scan(benign) is None


def test_printed_or_read_content_is_not_crime_evidence() -> None:
    """
    strace quotes byte buffers and argv inside call lines, and the
    visible output stream is sample-controlled: a sample that prints or
    reads the *text* of a crime-shaped syscall line must not trigger a
    kill. Anchoring makes a match require an actual syscall statement.
    """
    detector = SignalMonitor(syscall_signals_for_platform("linux"))

    # Fake lines quoted inside a read buffer look like a full trace.
    fake_trace = (
        'read(4, "rename(\\"/x\\", \\"/x.CRYPT\\")\\n'
        'connect(3, {sa_family=AF_INET, sa_data=\\"x\\"})\\n'
        "unshare(CLONE_NEWNS)\\n"
        'openat(1, \\"/etc/rc.local\\", O_WRONLY)\\n'
        'execve(\\"/usr/bin/crontab\\", [\\"crontab\\", \\"-l\\"])\\n", 256) = 191'
    )
    assert detector.scan(fake_trace) is None

    # Argv text of an ordinary shell exec lies about crontab: only the
    # executed path counts, never argv strings.
    assert (
        detector.scan(
            'execve("/bin/sh", ["sh", "-c", "echo please run crontab && systemctl start"]) = 0'
        )
        is None
    )


def test_honeypot_detector_matches_only_mounted_decoys() -> None:
    """
    The honeypot detector scans exactly the filenames the backends module
    mounts; a read into a legit system path stays clean.
    """
    detector = HoneypotMonitor(
        configs.SANDBOX_HONEYPOT_FILES, trace_head=TRACE_FILE_SYSCALL_HEAD
    )
    finding = detector.scan(HONEYPOT_TRACE)
    assert finding is not None
    assert "invoice_2026_Q4.docx" in finding.matched
    assert detector.scan('openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3') is None


def test_printed_decoy_names_are_not_honeypot_evidence() -> None:
    """
    A sample can print or read a decoy filename without touching it;
    only a file-syscall statement over a mounted decoy counts.
    """
    detector = HoneypotMonitor(
        configs.SANDBOX_HONEYPOT_FILES, trace_head=TRACE_FILE_SYSCALL_HEAD
    )
    assert detector.scan("I scanned your drive and found invoice_2026_Q4.docx") is None
    assert (
        detector.scan('read(3, "invoice_2026_Q4.docx appears in my list", 32) = 32')
        is None
    )


def test_detonate_default_traces_and_app_does_not() -> None:
    """
    Unknown samples are watched by default; app and browser keep their
    presets lenient.
    """
    assert detonate_policy("/tmp/x.exe").trace is True
    assert default_policy("app").trace is False
    assert default_policy("browser").trace is False


def test_describe_shows_the_trace_state() -> None:
    """
    The trace flag is visible in policy descriptions as "strace"/"off".
    """
    assert describe(default_policy("detonate"))["trace"] == "strace"
    assert describe(default_policy("app"))["trace"] == "off"


@pytest.mark.skipif(
    not shutil.which("bwrap") or not seccomp.seccomp_available(),
    reason="seccomp not available on this host",
)
def test_seccomp_unblocks_tracer_reaches_for_trace_mode() -> None:
    """
    With the tracer allow the compiled denylist filter differs - the
    unblock applies to the tracer, while the sample's ptrace attempts
    still surface as scanable trace lines.
    """
    without = seccomp.build_seccomp_program("denylist")
    with_tracer = seccomp.build_seccomp_program(
        "denylist", allow=configs.SANDBOX_TRACE_SYSCALLS
    )
    assert without is not None and with_tracer is not None
    assert without != with_tracer


def test_trace_command_wraps_the_sample_through_strace() -> None:
    """
    A trace policy runs sh -c 'strace ... exec "$@"' with the sample as
    the first positional argument; without trace the binary stays direct.
    """
    traced = build_bwrap_command(
        Policy(name="t", intent="detonate", trace=True), "/tmp/sample", ["--flag"]
    )
    untraced = build_bwrap_command(
        Policy(name="t", intent="detonate"), "/tmp/sample", ["--flag"]
    )

    traced_statement = (
        "strace -f -q -s 128 -e inject=kill,tgkill:error=EPERM "
        "-o /proc/self/fd/0 "
        '/bin/sh -c \'exec "$@" 0</dev/null\' corebytes-trace-shim "$@"'
    )
    assert traced[-6:] == [
        "/bin/sh",
        "-c",
        traced_statement,
        "sh",
        "/tmp/sample",
        "--flag",
    ]
    # Finding #4: the sample's own stdin is redirected to /dev/null, so it
    # never inherits the trace pipe (the wrapper's fd 0) and cannot inject
    # into the trusted trace stream.
    assert "0</dev/null" in traced_statement
    assert untraced[-2:] == ["/tmp/sample", "--flag"]
    assert "strace" not in " ".join(untraced)
