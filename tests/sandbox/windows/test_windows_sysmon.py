"""
Tests for the Windows Sysmon trace module.
The normalizer and the ancestry filter are fed with hand-built
RenderedXml batches (the exact shape wevtutil returns), so the tests
never depend on a Sysmon install - the same way the Linux trace tests
never depend on strace.
"""

import pytest

from corebytes.config.constants import SYSMON_EVENT_NAMES
from corebytes.sandbox.windows.sysmon import (
    SysmonChannelMissing,
    SysmonTrace,
)

# One Sysmon event: ransomware creating a decoy-named file in Documents.
_FILE_CREATE = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
    "<System><EventID>11</EventID><EventRecordID>4021</EventRecordID>"
    "<Computer>WIN-VM</Computer></System>"
    "<EventData>"
    '<Data Name="UtcTime">2026-11-05 10:00:00.000</Data>'
    '<Data Name="ProcessGuid">00000000-0000-0000-0000-000000000001</Data>'
    '<Data Name="Image">C:\\Malware\\sample.exe</Data>'
    '<Data Name="TargetFilename">C:\\Users\\vb\\Documents\\invoice_2026_Q4.docx</Data>'
    "</EventData></Event>"
)

# Another process's event (background noise of the machine).
_NOISE_CONNECT = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
    "<System><EventID>3</EventID><EventRecordID>4022</EventRecordID></System>"
    "<EventData>"
    '<Data Name="Image">C:\\Windows\\System32\\svchost.exe</Data>'
    '<Data Name="Protocol">tcp</Data>'
    '<Data Name="DestinationIp">93.184.216.34</Data>'
    '<Data Name="DestinationPort">443</Data>'
    "</EventData></Event>"
)


def _spawn(sample: str = "sample") -> SysmonTrace:
    return SysmonTrace(sample_path=sample)


class TestNormalization:
    def test_event_becomes_one_pseudo_syscall_line(self):
        trace = _spawn("C:\\Malware\\sample.exe")
        lines = trace._normalize(_FILE_CREATE)
        assert lines == [
            'sysmon_file_create(image="C:\\Malware\\sample.exe", '
            'target_filename="C:\\Users\\vb\\Documents\\invoice_2026_Q4.docx")'
        ]

    def test_bookmark_advances_to_the_last_seen_record(self):
        trace = _spawn("C:\\Malware\\sample.exe")
        trace._bookmark = 0
        trace._normalize(_FILE_CREATE)
        assert trace._bookmark == 4021

    def test_unknown_event_ids_are_parsed_but_dropped(self):
        trace = _spawn("C:\\Malware\\sample.exe")
        clipboard = _FILE_CREATE.replace(">11<", ">24<").replace(">4021<", ">4031<")
        assert trace._normalize(clipboard) == []
        # A dropped event still moves the bookmark: the stream must not
        # re-deliver it on the next poll.
        assert trace._bookmark == 4031

    def test_garbage_xml_is_swallowed(self):
        trace = _spawn("x")
        assert trace._normalize("<Event><Broken") == []
        assert trace._normalize("") == []

    def test_camel_case_fields_become_snake_case(self):
        trace = _spawn("C:\\Malware\\sample.exe")
        lines = trace._normalize(
            _FILE_CREATE.replace(
                '<Data Name="TargetFilename">C:\\Users\\vb\\Documents\\invoice_2026_Q4.docx</Data>',
                '<Data Name="GrantedAccess">0x1F0FFF</Data>',
            ).replace(">11<", ">10<")
        )
        assert 'granted_access="0x1F0FFF"' in lines[0]
        assert "process_access" in lines[0]

    def test_cross_process_lines_carry_target_tree_membership(self):
        trace = _spawn("C:\\Malware\\sample.exe")
        trace._tree = {"c:\\malware\\sample.exe", "c:\\windows\\system32\\cmd.exe"}
        child_open = _FILE_CREATE.replace(
            '<Data Name="TargetFilename">C:\\Users\\vb\\Documents\\invoice_2026_Q4.docx</Data>',
            '<Data Name="TargetImage">C:\\Windows\\System32\\cmd.exe</Data>'
            '<Data Name="GrantedAccess">0x1FFFFF</Data>',
        ).replace(">11<", ">10<")
        foreign_open = child_open.replace("cmd.exe</Data>", "notepad.exe</Data>")
        lines = trace._normalize(child_open + foreign_open)
        assert 'target_in_tree="y"' in lines[0], lines[0]
        assert 'target_in_tree="n"' in lines[1], lines[1]
        # The annotation leads the line: the memory row anchors on it
        # right behind the opening parenthesis, and the custom scan
        # engine cannot bridge with a lookahead.
        assert lines[0].startswith('sysmon_process_access(target_in_tree="y", image=')
        assert lines[1].startswith('sysmon_process_access(target_in_tree="n", image=')

    def test_command_line_leads_the_data_fields(self):
        # Real system process-create events carry version strings with
        # parentheses ("(WinBuild.160101.0800)"); a row that reaches
        # command_line through a [^)]* scan would be fenced in by
        # them. The render lifts command_line behind the image.
        trace = _spawn("C:\\Malware\\sample.exe")
        lines = trace._normalize(
            _FILE_CREATE.replace(
                '<Data Name="TargetFilename">C:\\Users\\vb\\Documents\\invoice_2026_Q4.docx</Data>',
                '<Data Name="CommandLine">schtasks /create</Data>',
            )
        )
        assert 'command_line="schtasks /create"' in lines[0], lines[0]
        assert lines[0].startswith(
            'sysmon_file_create(image="C:\\Malware\\sample.exe", command_line='
        ), lines[0]


class TestFocus:
    def test_sample_events_pass_and_noise_is_dropped(self):
        trace = _spawn("C:\\Malware\\sample.exe")
        trace._tree = {"c:\\malware\\sample.exe"}
        sample = trace._normalize(_FILE_CREATE)
        assert sample, "the sample's own event must show up"
        lines = trace._normalize(_FILE_CREATE + _NOISE_CONNECT)
        # Only the sample's kept event returns; svchost's connect of the
        # same second must never reach the signal tables.
        assert all("svchost" not in line for line in lines)

    def test_child_processes_join_the_tree_via_the_parent_chain(self):
        trace = _spawn("c:\\malware\\sample.exe")
        trace._tree = {"c:\\malware\\sample.exe"}
        child_start = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>1</EventID><EventRecordID>5000</EventRecordID></System>"
            "<EventData>"
            '<Data Name="ProcessGuid">g2</Data>'
            '<Data Name="ParentProcessGuid">g1</Data>'
            '<Data Name="ParentImage">C:\\Malware\\sample.exe</Data>'
            '<Data Name="Image">C:\\Windows\\SysWOW64\\cmd.exe</Data>'
            "</EventData></Event>"
        )
        assert trace._normalize(child_start), "child creation is evidence"
        assert "c:\\windows\\syswow64\\cmd.exe" in trace._tree

    def test_sibling_processes_do_not_join_the_tree(self):
        trace = _spawn("c:\\malware\\sample.exe")
        trace._tree = {"c:\\malware\\sample.exe"}
        outsider = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>1</EventID><EventRecordID>5001</EventRecordID></System>"
            "<EventData>"
            '<Data Name="ParentImage">C:\\Windows\\Explorer.EXE</Data>'
            '<Data Name="Image">C:\\Windows\\notepad.exe</Data>'
            "</EventData></Event>"
        )
        assert trace._normalize(outsider) == []
        assert "c:\\windows\\notepad.exe" not in trace._tree

    def test_boxed_copy_path_seeds_the_tree(self):
        # Sandboxie copies the sample into the box file tree before
        # starting it, so Sysmon reports the image under
        # C:\Sandbox\... - not the launch path. The seed admits that
        # spelling: without it the run's every event is dropped and
        # the trace stays empty (the 18:21 detonation's silence).
        trace = SysmonTrace(
            sample_path=r"C:\Users\slanp\Downloads\Malware\abc\abc.exe",
            extra_seeds=(
                r"c:\sandbox\slanp\corebytes_abc\drive\c\users\slanp"
                r"\downloads\malware\abc\abc.exe",
            ),
        )
        boxed_start = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>1</EventID><EventRecordID>6000</EventRecordID></System>"
            "<EventData>"
            '<Data Name="ParentImage">C:\\Program Files\\Sandboxie-Plus\\Start.exe</Data>'
            '<Data Name="Image">'
            "C:\\Sandbox\\slanp\\corebytes_abc\\Drive\\C\\Users\\slanp"
            "\\Downloads\\Malware\\abc\\abc.exe</Data>"
            "</EventData></Event>"
        )
        lines = trace._normalize(boxed_start)
        assert lines, "the boxed image is the sample"
        assert 'image="C:\\Sandbox\\slanp\\corebytes_abc\\Drive\\C' in lines[0]


class TestPoller:
    def test_draining_starts_empty_even_without_a_worker(self):
        trace = _spawn("x")
        assert trace.poll_lines() == []

    def test_lines_hand_off_in_order(self):
        trace = _spawn("x")
        trace.lines.put('sysmon_process_create(image="a")')
        trace.lines.put('sysmon_file_create(image="a", target_filename="b")')
        assert trace.poll_lines() == [
            'sysmon_process_create(image="a")',
            'sysmon_file_create(image="a", target_filename="b")',
        ]
        assert trace.poll_lines() == []

    def test_stop_is_safe_without_a_started_worker(self):
        trace = _spawn("x")
        trace.stop()

    def test_missing_channel_raises_from_the_bookmark(self, monkeypatch, tmp_path):
        """
        A channel that does not exist is the Sysmon-not-installed case.
        """
        trace = _spawn("x")

        def fail_query(*args, **kwargs):
            completed = type(
                "Completed",
                (),
                {
                    "returncode": 15007,
                    "stdout": b"",
                    "stderr": b"The specified channel could not be found",
                },
            )
            return completed

        import subprocess as _subprocess

        monkeypatch.setattr(_subprocess, "run", fail_query)
        with pytest.raises(SysmonChannelMissing):
            trace._latest_record_id()

    def test_event_table_covers_the_signal_rows(self):
        """
        The rows in configs anchor on these names; renaming breaks them.
        """
        needed = {
            "process_create",
            "connect",
            "process_access",
            "create_remote_thread",
            "file_create",
            "registry_add",
            "registry_set",
            "file_delete",
            "driver_load",
            "raw_access_read",
        }
        assert needed <= set(SYSMON_EVENT_NAMES.values())


class TestRenderSanitisation:
    """
    Finding #14: attacker-controlled field values must not break the
    pseudo-line structure or a signal rule's [^)]* scan.
    """

    def test_parentheses_and_quotes_are_stripped_from_values(self):
        from corebytes.sandbox.windows.sysmon import _sanitize_value

        assert _sanitize_value("t (1).exe") == "t 1.exe"
        assert _sanitize_value('a"b') == "ab"
        assert _sanitize_value("line\nbreak") == "line break"

    def test_paren_named_image_no_longer_fences_a_rule(self):
        import re

        from corebytes.sandbox.windows.sysmon import _render_line

        line = _render_line(
            "file_create",
            r"C:\Users\Public\t (1).exe",
            {"TargetFilename": r"C:\Users\slanp\Downloads\invoice_2026_Q4.docx"},
        )
        # No structural ) survives inside the field values, so a rule that
        # scans [^)]* from the opening paren reaches the target_filename.
        rule = re.compile(
            r'sysmon_file_create\([^)]*target_filename="[^"]*Downloads', re.I
        )
        assert rule.search(line)

    def test_normalized_paren_child_write_is_detected(self):
        """The full normalizer + detector chain fires on a paren-named child."""
        from corebytes.monitoring import detectors_for_platform

        event = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>11</EventID><EventRecordID>5001</EventRecordID></System>"
            "<EventData>"
            '<Data Name="Image">C:\\Users\\Public\\t (1).exe</Data>'
            '<Data Name="TargetFilename">'
            "C:\\Users\\slanp\\Documents\\invoice_2026_Q4.docx</Data>"
            "</EventData></Event>"
        )
        trace = SysmonTrace(sample_path="C:\\Users\\Public\\t (1).exe")
        trace._tree.add("c:\\users\\public\\t (1).exe")
        (line,) = trace._normalize(event)
        # The auto-dup paren no longer survives in the rendered image path.
        assert "t (1).exe" not in line
        assert "t 1.exe" in line
        detectors = detectors_for_platform("windows", intent="detonate")
        assert any(d.scan(line) is not None for d in detectors)


class TestParseFailFastClosed:
    """
    Finding #15: a malformed event must not drop the whole poll's evidence.
    """

    def test_control_char_event_does_not_hide_the_batch(self):
        trace = SysmonTrace(sample_path="C:\\Users\\slanp\\Downloads\\sample.exe")
        trace._tree.add("c:\\users\\slanp\\downloads\\sample.exe")
        batch = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>1</EventID><EventRecordID>9001</EventRecordID></System>"
            "<EventData>"
            '<Data Name="Image">C:\\Users\\slanp\\Downloads\\sample.exe</Data>'
            '<Data Name="CommandLine">cmd /c evil\x01payload</Data>'
            '<Data Name="ParentImage">C:\\Users\\slanp\\Downloads\\sample.exe</Data>'
            "</EventData></Event>"
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>11</EventID><EventRecordID>9002</EventRecordID></System>"
            "<EventData>"
            '<Data Name="Image">C:\\Users\\slanp\\Downloads\\sample.exe</Data>'
            '<Data Name="TargetFilename">'
            "C:\\Users\\slanp\\Documents\\invoice_2026_Q4.docx</Data>"
            "</EventData></Event>"
        )
        lines = trace._normalize(batch)
        # Both events survive the control character, decoy write included.
        assert any("invoice_2026_Q4" in line for line in lines)
        assert len(lines) == 2

    def test_one_broken_event_does_not_drop_its_neighbours(self, monkeypatch):
        # Force the whole-batch parse to fail, then confirm per-event parsing
        # still recovers the well-formed events.
        import xml.etree.ElementTree as ET

        from corebytes.sandbox.windows import sysmon

        real = ET.fromstring
        calls = {"n": 0}

        def flaky(text):
            calls["n"] += 1
            if calls["n"] == 1 and "<events>" in text:
                raise ET.ParseError("forced batch failure")
            return real(text)

        monkeypatch.setattr(sysmon.ElementTree, "fromstring", flaky)
        trace = SysmonTrace(sample_path="C:\\Malware\\sample.exe")
        lines = trace._normalize(_FILE_CREATE)
        assert any("invoice_2026_Q4" in line for line in lines)
