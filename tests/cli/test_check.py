"""
Tests for the corebytes --check evidence report.
check (+ the ps registry) reads the meta.json state file a background
worker maintains and tails the background.log the worker streams into.
The report must survive broken registries, huge logs and missing files,
and it must pick the newest instance when the caller names none.
"""

import json

import pytest

import corebytes.cli.check as check_module
import corebytes.cli.ps as ps_module
from corebytes.cli.check import _tail_lines, check


def _instance(folder, **meta_overrides):
    """
    Create one app folder with a registry entry and an evidence log.
    """
    meta = {
        "status": "running",
        "pid": 1234,
        "file": folder.name,
        "policy": "detonate",
        "argv": [],
        "started_at": "2026-11-03T10:00:00+00:00",
        "log": str(folder / "background.log"),
        "exit_code": None,
        "duration": None,
        "reason": None,
    }
    meta.update(meta_overrides)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "meta.json").write_text(json.dumps(meta))
    log = folder / "background.log"
    log.write_text(
        "CoreBytes run log\n"
        '[strace] execve("/bin/ls") = 0\n'
        '[strace] openat("/home/corebytes") = 3\n'
        "output:\n"
        "  hello from the sample\n"
        "[sandbox] backend=bwrap stopped=False duration=8s\n"
        "Sandbox result: 0\n"
    )
    return log


class TestTail:
    """
    The backward tail must not load whole multi-MB strace logs.
    """

    def test_missing_file_yields_no_lines(self, tmp_path):
        """
        A failed run may never have written its log.
        """
        assert _tail_lines(tmp_path / "background.log") == []

    def test_returns_the_final_lines_in_order(self, tmp_path):
        """
        The tail is the log's end, not its middle.
        """
        log = tmp_path / "log"
        log.write_text("\n".join(f"line{i}" for i in range(50)) + "\n")
        tail = _tail_lines(log, count=5)
        assert tail == ["line45", "line46", "line47", "line48", "line49"]

    def test_lines_survive_torn_multibyte_writes(self, tmp_path):
        """
        A broken utf-8 byte degrades to replacement chars, never a crash.
        """
        log = tmp_path / "log"
        log.write_bytes(b"ok line 1\n\xff\xfe torn line 2\nfinal line 3\n")
        tail = _tail_lines(log, count=2)
        assert tail[1] == "final line 3"
        assert "torn line 2" in tail[0]


class TestCheckReport:
    """
    The report renders one instance's state plus its evidence tail.
    """

    @pytest.fixture(autouse=True)
    def isolated_apps_dir(self, tmp_path, monkeypatch):
        """
        Point check at an empty apps dir per test, wide output rows.
        """
        monkeypatch.setattr(check_module, "APPS_DIR", tmp_path)
        monkeypatch.setattr(ps_module, "APPS_DIR", tmp_path)
        from corebytes.cli.context import console

        console.width = 240
        return tmp_path

    def test_no_instances_prints_a_hint(self, isolated_apps_dir, capsys):
        """
        An empty registry is a yellow hint, not an empty crash.
        """
        assert check() == 1
        assert "No background sandbox instances" in capsys.readouterr().out

    def test_unknown_name_reports_and_fails(self, isolated_apps_dir, capsys):
        """
        A named check for a non-existing folder is a clean error.
        """
        assert check("ghost.elf") == 1
        assert "No such background instance 'ghost.elf'" in capsys.readouterr().out

    def test_report_shows_status_reason_and_tail(
        self, isolated_apps_dir, capsys, monkeypatch
    ):
        """
        A named instance renders its fields and the log's last lines.
        """
        log = _instance(
            isolated_apps_dir / "sample.elf",
            status="stopped",
            reason="the sample renamed a decoy document",
        )
        monkeypatch.setattr(ps_module, "pid_alive", lambda pid: False)
        assert check("sample.elf") == 0
        out = capsys.readouterr().out
        assert "sample.elf" in out
        assert "stopped" in out
        assert "the sample renamed a decoy document" in out
        assert "hello from the sample" in out
        assert "Sandbox result: 0" in out
        assert str(log) in out

    def test_without_name_the_newest_instance_wins(self, isolated_apps_dir, capsys):
        """
        A name-less check reports the most recently started instance.
        """
        _instance(isolated_apps_dir / "old.elf", started_at="2026-11-01T10:00:00+00:00")
        _instance(isolated_apps_dir / "new.elf", started_at="2026-11-03T10:00:00+00:00")
        assert check() == 0
        out = capsys.readouterr().out
        assert "new.elf" in out
        assert "old.elf" not in out

    def test_malformed_meta_folder_is_not_a_crash(self, isolated_apps_dir, capsys):
        """
        A worker that died mid-write must not take the check down.
        """
        broken = isolated_apps_dir / "broken.elf"
        broken.mkdir()
        (broken / "meta.json").write_text('{"status": "run')
        assert check() == 1
        assert "No background sandbox instances" in capsys.readouterr().out

    def test_huge_log_skips_the_event_count(
        self, isolated_apps_dir, capsys, monkeypatch
    ):
        """
        A log over the cap is described, not scanned line by line.
        """
        monkeypatch.setattr(check_module, "LARGE_LOG_BYTES", 10)
        _instance(isolated_apps_dir / "big.elf")
        assert check("big.elf") == 0
        out = capsys.readouterr().out
        assert "many (log over" in out
