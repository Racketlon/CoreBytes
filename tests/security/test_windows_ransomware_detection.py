"""Regression: ransomware is detected even when writes are blocked at driver level."""

from corebytes.monitoring.registry import handler_for_platform


def test_blocked_writes_still_detected_via_permission_tools():
    # Hardened box: no sysmon_file_create events (writes denied by Sandboxie).
    # WannaCry still spawns icacls/attrib - the only observable ransomware tell.
    tail = "\n".join(
        [
            r'sysmon_process_create(image="C:\Users\u\Downloads\wannacry.exe", command_line="x")',
            r'sysmon_process_terminate(image="C:\Windows\SysWOW64\icacls.exe", process_id="1", user="X")',
        ]
    )
    finding = handler_for_platform("windows", intent="detonate").scan(tail)
    assert finding is not None
    assert "permissions" in finding.reason


def test_benign_process_does_not_fire():
    tail = r'sysmon_process_create(image="C:\Windows\System32\notepad.exe", command_line="notepad")'
    assert handler_for_platform("windows", intent="detonate").scan(tail) is None
