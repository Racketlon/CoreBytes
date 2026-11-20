"""
Tests for the corebytes ps overview.
ps reads the meta.json registry the background worker maintains per app
folder and turns the stored lifecycle states into one table. Dead
worker processes must not stay "running" forever, and a broken meta file
must not take the overview down.
"""

import json

import pytest

import corebytes.cli.ps as ps_module
from corebytes.cli.ps import _load_meta, _refresh, ps


class TestMetaLoading:
    """
    A unreadable registry entry degrades to nothing, never to a crash.
    """

    def test_broken_json_yields_none(self, tmp_path):
        """
        A truncated meta file (worker died mid-write) is skipped.
        """
        broken = tmp_path / "meta.json"
        broken.write_text('{"status": "run')
        assert _load_meta(broken) is None

    def test_valid_json_is_parsed(self, tmp_path):
        """
        A complete entry reaches the table as a dict.
        """
        good = tmp_path / "meta.json"
        good.write_text(json.dumps({"status": "running", "pid": 99}))
        assert _load_meta(good) == {"status": "running", "pid": 99}


class TestRefresh:
    """
    Non-final states are re-checked against the worker's pid.
    The worker writes its own final states (completed, stopped, ...);
    starting/running however only hold while the process actually exists.
    """

    def test_running_with_dead_worker_reports_lost(self, monkeypatch):
        """
        A worker that died before its last update did not keep running.
        """
        monkeypatch.setattr(ps_module, "pid_alive", lambda pid: False)
        assert _refresh("running", 4242) == "lost"
        assert _refresh("starting", 4242) == "lost"

    def test_running_with_live_worker_stays_running(self, monkeypatch):
        """
        A live worker keeps the state it wrote.
        """
        monkeypatch.setattr(ps_module, "pid_alive", lambda pid: True)
        assert _refresh("running", 4242) == "running"

    def test_final_states_are_never_rewritten(self, monkeypatch):
        """
        completed/stopped/... are the worker's verdict; ps trusts them.
        """
        monkeypatch.setattr(ps_module, "pid_alive", lambda pid: False)
        assert _refresh("completed", 4242) == "completed"
        assert _refresh("stopped", 4242) == "stopped"
        assert _refresh("timedout", 4242) == "timedout"


class TestPsTable:
    """
    The overview scans app folders and renders each registry entry.
    """

    @pytest.fixture(autouse=True)
    def isolated_apps_dir(self, tmp_path, monkeypatch):
        """
        Point ps at an empty apps dir per test, wide table output.
        """
        monkeypatch.setattr(ps_module, "APPS_DIR", tmp_path)
        from corebytes.cli.context import console

        console.width = 240
        return tmp_path

    def test_empty_registry_says_so(self, isolated_apps_dir, capsys):
        """
        No meta anywhere -> a hint, and a non-zero exit for scripts.
        """
        assert ps() == 1
        assert "No background sandbox instances" in capsys.readouterr().out

    def test_lists_finished_and_running_instances(
        self, isolated_apps_dir, capsys, monkeypatch
    ):
        """
        Two app folders produce two rows with their stored states.
        """
        monkeypatch.setattr(ps_module, "pid_alive", lambda pid: pid == 1234)
        finished = isolated_apps_dir / "good.elf"
        finished.mkdir(parents=True)
        (finished / "meta.json").write_text(
            json.dumps(
                {
                    "status": "completed",
                    "pid": 9999,
                    "file": "good.elf",
                    "policy": "malware1",
                    "exit_code": 0,
                    "started_at": "2026-11-02T10:00:00+00:00",
                    "duration": 2.5,
                    "reason": None,
                    "log": "/tmp/run.log",
                }
            )
        )
        running = isolated_apps_dir / "bad.elf"
        running.mkdir(parents=True)
        (running / "meta.json").write_text(
            json.dumps(
                {
                    "status": "stopped",
                    "pid": 1234,
                    "file": "bad.elf",
                    "policy": "detonate",
                    "exit_code": -15,
                    "started_at": "2026-11-02T10:00:05+00:00",
                    "duration": 1.0,
                    "reason": "the sample renamed a decoy document",
                    "log": "/tmp/run.log",
                }
            )
        )
        assert ps() == 0
        out = capsys.readouterr().out
        assert "good.elf" in out
        assert "bad.elf" in out
        assert "completed" in out
        assert "stopped" in out
        assert "the sample renamed a decoy document" in out

    def test_single_app_filter(self, isolated_apps_dir, capsys, monkeypatch):
        """
        corebytes ps <name> restricts the table to one app folder.
        """
        monkeypatch.setattr(ps_module, "pid_alive", lambda pid: False)
        for name in ("a.elf", "b.elf"):
            (isolated_apps_dir / name).mkdir()
            (isolated_apps_dir / name / "meta.json").write_text(
                json.dumps({"status": "running", "pid": 1, "file": name})
            )
        assert ps("a.elf") == 0
        out = capsys.readouterr().out
        assert "a.elf" in out
        assert "b.elf" not in out
