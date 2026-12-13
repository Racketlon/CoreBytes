"""
Tests for the runtime monitoring package and its platform registry.
"""

import shutil
from pathlib import Path

import pytest

from corebytes.sandbox.handler import SandboxHandler
from corebytes.sandbox.linux.sandbox import LinuxSandbox
import corebytes.monitoring as monitoring
from corebytes.monitoring import (
    Monitor,
    MonitorFinding,
    MonitorHandler,
    available_platforms,
    detectors_for_platform,
    handler_for_platform,
)
from corebytes.monitoring.signals import (
    SignalMonitor,
    syscall_signals_for_platform,
)


class AlwaysHits(Monitor):
    """
    Detector that fires on anything, to test handler priority.
    """

    def scan(self, tail: str) -> MonitorFinding | None:
        return MonitorFinding(reason="always", matched=tail[:5])


class NeverHits(Monitor):
    """
    Detector that never fires.
    """

    def scan(self, tail: str) -> MonitorFinding | None:
        return None


def test_trace_table_resolves_by_naming_convention() -> None:
    """
    The windows table resolves like any other platform's table now.
    """
    table = syscall_signals_for_platform("windows")
    assert len(table) >= 10


def test_trace_table_rejects_a_missing_table() -> None:
    with pytest.raises(KeyError) as excinfo:
        syscall_signals_for_platform("macos")
    assert "MACOS_SANDBOX_SYSCALLS" in str(excinfo.value)


def test_signal_monitor_reports_a_finding() -> None:
    monitor = SignalMonitor(syscall_signals_for_platform("linux"))
    finding = monitor.scan('rename("/tmp/a", "/tmp/docs.encoded.CRYPT")')
    assert finding is not None
    assert "CRYPT" in finding.matched


def test_signal_monitor_reports_the_plain_user_reason() -> None:
    finding = SignalMonitor(syscall_signals_for_platform("linux")).scan(
        "8 ptrace(PTRACE_PEEKTEXT, 1, 0x40, 0) = -1 EPERM"
    )
    assert finding is not None
    assert "memory" in finding.reason


def test_signal_monitor_with_every_table_passes_harmless_output() -> None:
    for platform in available_platforms():
        assert (
            SignalMonitor(syscall_signals_for_platform(platform)).scan(
                '8 getrandom("\\x18", 8, GRND_NONBLOCK) = 8\n'
            )
            is None
        )


def test_handler_returns_first_finding_in_priority_order() -> None:
    handler = MonitorHandler(
        [AlwaysHits(), SignalMonitor(syscall_signals_for_platform("linux"))]
    )
    finding = handler.scan("anything at all")
    assert finding is not None
    assert finding.reason == "always"


def test_platform_resolution_for_handler_receivers() -> None:
    """
    No default OS: the sandbox handler resolves monitors from detect_os.
    """
    handler = SandboxHandler("Linux")
    assert handler.monitor.scan('rename("/x", "/y.CRYPT")') is not None
    assert handler.monitor.scan("harmless") is None
    assert (
        LinuxSandbox(Path("/tmp"), monitor=handler.monitor).monitor is handler.monitor
    )


def test_unmapped_os_yields_a_silent_handler() -> None:
    """
    macOS has no folder yet: the handler must not fail, just never hit.
    """
    silent = SandboxHandler("Darwin")
    assert isinstance(silent.monitor, MonitorHandler)
    assert silent.monitor.scan("anything") is None


def test_registry_discovers_existing_platform_folders() -> None:
    platforms = available_platforms()
    assert "linux" in platforms
    assert "windows" in platforms
    assert "base" not in platforms


def test_platform_detectors_tolerate_a_silent_feed() -> None:
    linux_detectors = detectors_for_platform("linux")
    windows_detectors = detectors_for_platform("windows")
    # linux carries two trace-stream detectors: the syscall trace
    # monitor and the honeypot; the windows folder mirrors it with the
    # Sysmon signal table and its own decoy head.
    assert len(linux_detectors) >= 2
    assert len(windows_detectors) >= 2
    for detector in (*linux_detectors, *windows_detectors):
        # Every detector tolerates a silent feed: none must crash on a
        # tail that has nothing for it.
        assert detector.scan("harmless output") is None


def test_windows_detectors_scan_the_pseudo_syscall_stream() -> None:
    """
    The chain reacts to Sysmon-pseudo lines, to plain output nothing.
    """
    handler = handler_for_platform("windows")
    hit = handler.scan(
        'sysmon_registry_set(image="C:\\M\\s.exe", target_object='
        '"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil"'
        ")"
    )
    assert hit is not None
    assert hit.reason == "installs itself so that it comes back after a reboot"
    assert handler.scan("harmless sample output") is None


def test_handler_for_platform_includes_shared_detector() -> None:
    handler = handler_for_platform("linux")
    assert handler.scan('rename("/a", "/b.encoded.CRYPT")') is not None
    assert handler.scan("harmless output") is None


def test_unknown_platform_raises_with_available_names() -> None:
    with pytest.raises(KeyError) as excinfo:
        handler_for_platform("android")
    assert "linux" in str(excinfo.value)


def test_new_platform_folder_is_picked_up_automatically() -> None:
    """
    Contributor workflow: drop a folder with detectors(), no other change.
    """
    package_path = Path(monitoring.__file__).parent
    macos = package_path / "macos"
    macos.mkdir(exist_ok=True)
    (macos / "__init__.py").write_text(
        "from corebytes.monitoring.base import Monitor, MonitorFinding\n"
        "class AlwaysHits(Monitor):\n"
        "    def scan(self, tail: str) -> MonitorFinding | None:\n"
        "        return MonitorFinding(reason='always', matched=tail[:5])\n"
        "def detectors(intent='detonate'):\n    return [AlwaysHits()]\n",
        encoding="utf-8",
    )
    try:
        available_platforms.cache_clear()
        detectors_for_platform.cache_clear()
        assert "macos" in available_platforms()
        handler = handler_for_platform("macos")
        finding = handler.scan("totally harmless")
        assert finding is not None
        assert finding.reason == "always"
        assert available_platforms.cache_info()
    finally:
        shutil.rmtree(macos, ignore_errors=True)
        available_platforms.cache_clear()
        detectors_for_platform.cache_clear()


def test_platform_without_trace_table_fails_with_clear_direction() -> None:
    """
    A contributed OS without its configs table gets a named error.
    """
    package_path = Path(monitoring.__file__).parent
    freebsd = package_path / "freebsd"
    freebsd.mkdir(exist_ok=True)
    (freebsd / "__init__.py").write_text(
        "from corebytes.monitoring.signals import SignalMonitor, "
        "syscall_signals_for_platform\n"
        "def detectors(intent='detonate'):\n"
        "    return [SignalMonitor(syscall_signals_for_platform('freebsd'))]\n",
        encoding="utf-8",
    )
    try:
        available_platforms.cache_clear()
        detectors_for_platform.cache_clear()
        with pytest.raises(KeyError) as excinfo:
            handler_for_platform("freebsd")
        assert "FREEBSD_SANDBOX_SYSCALLS" in str(excinfo.value)
    finally:
        shutil.rmtree(freebsd, ignore_errors=True)
        available_platforms.cache_clear()
        detectors_for_platform.cache_clear()


def test_honeypot_detects_openat2_decoy_open() -> None:
    """
    Finding #13: a decoy opened through openat2 (not just openat) must still
    trip the honeypot detector.
    """
    detectors = detectors_for_platform("linux", intent="detonate")
    trace = (
        '4242 openat2(AT_FDCWD, "/home/corebytes/Documents/'
        'invoice_2026_Q4.docx", {flags=O_RDONLY}) = 3\n'
    )
    hits = [d.scan(trace) for d in detectors]
    assert any(h is not None and "decoy" in h.reason for h in hits)


def test_file_monitor_covers_openat2_and_execveat() -> None:
    """
    Finding #13: the file-syscall head must recognise openat2 and execveat,
    and io_uring must be denied so no untraced I/O path exists.
    """
    import re

    from corebytes.config.configs import (
        SANDBOX_SECCOMP_DENYLIST,
        TRACE_FILE_SYSCALL_HEAD,
        TRACE_FILE_SYSCALLS,
    )

    assert "openat2" in TRACE_FILE_SYSCALLS
    assert "execveat" in TRACE_FILE_SYSCALLS
    head = re.compile(TRACE_FILE_SYSCALL_HEAD)
    assert head.search('1 openat2(AT_FDCWD, "/x") = 3')
    assert head.search('1 execveat(3, "", NULL) = 0')
    for call in ("io_uring_setup", "io_uring_enter", "io_uring_register"):
        assert call in SANDBOX_SECCOMP_DENYLIST
