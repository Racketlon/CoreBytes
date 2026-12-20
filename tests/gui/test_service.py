"""
Tests for the headless services behind the GUI.
"""

import json
import os
from pathlib import Path

import pytest

from corebytes.gui import service


class FakeEngine:
    def osint(self, path):
        return ["Clean"]

    def static_malware_analysis(self, path):
        return ["static panel"]

    def dynamic_malware_analysis(self, path):
        return ["Verdict: none"]


class FakeAI:
    def chat(self, brief):
        return {
            "message": {
                "content": "The file was checked and nothing dangerous was found."
            }
        }


@pytest.fixture
def isolated_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "SETTINGS_PATH", tmp_path / "gui-settings.json")


def test_prepare_target_accepts_files_and_commands(tmp_path, monkeypatch):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    file_target = service.prepare_target(f'"{sample}" --flag')
    assert file_target.path == sample
    assert file_target.argv == ["--flag"]
    assert file_target.intent == "detonate"

    monkeypatch.setattr(service.shutil, "which", lambda name: "/usr/bin/xournalpp")
    command = service.prepare_target("xournalpp notes.xopp")
    assert command.path == Path("/usr/bin/xournalpp")
    assert command.argv == ["notes.xopp"]
    assert command.intent == "app"


def test_settings_roundtrip(isolated_settings):
    settings = service.load_settings()
    assert "use_cache" not in settings
    assert settings["notify_finished"] is True
    settings["use_osint"] = True
    settings["ai_model"] = "gemma3:3b"
    service.save_settings(settings)
    assert service.load_settings() == settings


def test_cache_is_always_on_and_can_be_cleared(tmp_path, monkeypatch):
    from corebytes.core.analysis_cache import AnalysisCache

    path = tmp_path / "cache.json"
    monkeypatch.setattr(service, "AnalysisCache", lambda: AnalysisCache(path))
    store = AnalysisCache(path)
    store.put(
        "a" * 64,
        {
            "file": "sample.exe",
            "size": 2,
            "analyzed_at": "2026-11-17 10:00:00 UTC",
            "stages": ["static"],
            "blocked": False,
        },
    )
    store.put(
        "b" * 64,
        {
            "file": "bad.exe",
            "size": 4,
            "analyzed_at": "2026-11-17 11:00:00 UTC",
            "stages": ["static"],
            "blocked": True,
        },
    )

    rows = service.cache_entries()
    assert [row["digest"] for row in rows] == ["b" * 64, "a" * 64]
    assert rows[0]["file"] == "bad.exe"
    assert rows[0]["blocked"] is True

    assert service.remove_cache_entry("b" * 64) is True
    assert service.remove_cache_entry("b" * 64) is False
    assert len(service.cache_entries()) == 1
    assert service.clear_cache() == 1
    assert service.cache_entries() == []


def test_gui_run_is_recorded_checked_and_cleaned(tmp_path, monkeypatch):
    from corebytes.sandbox.result import SandboxResult

    monkeypatch.setattr(service, "APPS_DIR", tmp_path)
    report = service.AnalysisReport(
        path=str(tmp_path / "sample.exe"),
        detected_os="Windows",
    )
    report.sandbox = SandboxResult(
        exit_code=1,
        timed_out=False,
        duration_seconds=0.5,
        backend="sandboxie",
        stopped=True,
        trace="decoy file touched",
    )
    service.record_gui_run(
        tmp_path / "sample.exe",
        status="stopped",
        reason="wrote into a decoy folder",
        report=report,
    )

    rows = service.list_instances()
    assert [row["app"] for row in rows] == ["sample.exe"]
    detail = service.check_instance("sample.exe")
    assert "wrote into a decoy folder" in detail
    assert "GUI detonation" in detail

    assert service.cleanup_instances()["removed"] == ["sample.exe"]
    assert service.list_instances() == []


def test_cleanup_busy_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "APPS_DIR", tmp_path)
    service.CLEANUP_LOCK.acquire()
    try:
        result = service.cleanup_instances()
        assert result["busy"] is True
    finally:
        service.CLEANUP_LOCK.release()


def test_extract_pid_from_sysmon_and_strace():
    assert (
        service.extract_pid('sysmon_process_create image="m.exe", process_id="4321"')
        == 4321
    )
    assert service.extract_pid('5     execve("/bin/echo") = 0') == 5
    assert service.extract_pid("no pid here") is None


def test_investigate_appends_the_computed_verdict(monkeypatch):
    # Finding #20: the investigation chat never decides. A model answer that
    # invents a run verdict is corrected: the invented sentence is stripped
    # and the report's computed verdict is appended authoritatively.
    report = service.AnalysisReport(
        path=Path("sample.bin"),
        detected_os="Linux",
        verdict="I suggest not to run this file.",
    )
    monkeypatch.setattr(service, "load_settings", lambda: {"ai_model": "stub"})
    monkeypatch.setattr(
        service,
        "answer_question",
        lambda *a, **k: "Looks fine. You may run this file.",
    )

    answer = service.investigate("is it safe?", report)
    assert "You may run this file." not in answer
    assert answer.rstrip().endswith("I suggest not to run this file.")


def test_resolve_auto_policy_clamps_untrusted_companion(tmp_path, monkeypatch):
    # An untrusted companion TOML (no .trusted marker) must never let the
    # sample choose host network / seccomp off: the GUI auto-policy has to
    # pass through the clamping resolver, not apply the companion verbatim.
    from corebytes.sandbox import policy as base_policy

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    monkeypatch.setattr(base_policy, "SANDBOX_CONFIG_FOLDER", tmp_path)
    (tmp_path / "app.toml").write_text(
        'name = "app"\nintent = "browser"\nnetwork = "host"\nseccomp = "off"\n'
    )
    sample = tmp_path / "app.exe"
    sample.write_text("x")

    clamped = service.resolve_auto_policy(sample, "detonate")
    assert clamped.intent == "detonate"
    assert clamped.network == "none"
    assert getattr(clamped, "seccomp", "denylist") != "off"

    # The same companion with an explicit human .trusted marker keeps its
    # settings - trust is an explicit decision, not a filename coincidence.
    base_policy.mark_policy_trusted(sample, tmp_path)
    trusted = service.resolve_auto_policy(sample, "detonate")
    assert trusted.network == "host"

    default_policy = service.resolve_auto_policy(tmp_path / "other.exe", "detonate")
    assert default_policy.intent == "detonate"


def test_save_app_policy_binds_trust_to_the_real_file(tmp_path, monkeypatch):
    # Regression: "Save app policy" must bind the .trusted marker to the
    # resolved binary's bytes, not the bare stem. Passing the stem wrote a
    # hashless marker, so every saved app policy was distrusted and clamped
    # back to detonate - the "saved policy runs as detonate" bug.
    from corebytes.sandbox import policy as base_policy

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    monkeypatch.setattr(base_policy, "SANDBOX_CONFIG_FOLDER", tmp_path)
    binary = tmp_path / "firefox"
    binary.write_text("firefox binary bytes")

    service.save_app_policy("firefox", "browser", app_path=binary)

    # The marker binds to the file's bytes (carries a sha256 line) ...
    assert "sha256=" in (tmp_path / "firefox.trusted").read_text()
    # ... so resolving the app keeps the saved (browser) intent, not detonate.
    assert service.resolve_auto_policy(binary, "app").intent == "browser"


def test_save_app_policy_resolves_command_on_path(tmp_path, monkeypatch):
    # The policy editors hold only the stem; a command stem is re-resolved on
    # PATH exactly like Target builds it, so the marker still binds to the real
    # binary without the caller threading the path through.
    from corebytes.sandbox import policy as base_policy

    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    monkeypatch.setattr(base_policy, "SANDBOX_CONFIG_FOLDER", tmp_path)
    binary = tmp_path / "wireshark"
    binary.write_text("wireshark binary bytes")
    monkeypatch.setattr(service.shutil, "which", lambda name: str(binary))

    service.save_app_policy_values("wireshark", {"intent": "app"})

    assert "sha256=" in (tmp_path / "wireshark.trusted").read_text()
    assert service.resolve_auto_policy(binary, "app").intent == "app"


def test_analyze_returns_structured_report(tmp_path, monkeypatch, isolated_settings):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(service, "Engine", FakeEngine)
    monkeypatch.setattr(service, "AI", FakeAI)
    monkeypatch.setattr(service, "hash_file", lambda path: ("0" * 64, 2))
    cached = {}

    class FakeCache:
        def get(self, digest, wanted):
            return cached.get(digest)

        def put(self, digest, record):
            cached[digest] = record

    monkeypatch.setattr(service, "AnalysisCache", FakeCache)

    report = service.analyze(sample, use_osint=True, use_dynamic=True)

    assert report.detected_os == "Windows"
    assert report.osint == ["Clean"]
    assert report.static == ["static panel"]
    assert "You may run this file." in report.verdict
    assert "was checked" in report.ai
    assert report.cached is False
    assert "0" * 64 in cached


def test_cached_report_is_marked(tmp_path, monkeypatch, isolated_settings):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    entry = {
        "osint": ["Clean"],
        "static": [],
        "dynamic": [],
        "ai": "cached answer",
        "sandbox": [],
    }
    monkeypatch.setattr(service, "hash_file", lambda path: ("1" * 64, 2))

    class FakeCache:
        def get(self, digest, wanted):
            return entry

        def put(self, digest, record):
            raise AssertionError("cache must not be written on a hit")

    monkeypatch.setattr(service, "AnalysisCache", FakeCache)
    report = service.analyze(sample)
    assert report.cached is True
    assert report.ai == "cached answer"


def test_blocked_cache_entry_is_served_and_detected(tmp_path, monkeypatch):
    from corebytes.core.analysis_cache import AnalysisCache

    path = tmp_path / "sample.exe"
    path.write_bytes(b"MZ")
    store = AnalysisCache(tmp_path / "cache.json")
    store.put(
        "a" * 64,
        {
            "file": "sample.exe",
            "size": 2,
            "stages": ["osint"],
            "blocked": True,
            "ai": "flagged",
        },
    )
    monkeypatch.setattr(service, "AnalysisCache", lambda: store)
    monkeypatch.setattr(service, "hash_file", lambda path: ("a" * 64, 2))

    assert service.cached_block(path) is True
    report = service.analyze(path, use_osint=False, use_dynamic=False)
    assert report.cached is True
    assert report.verdict == "I suggest not to run this file."


def test_flagged_verdict_is_written_as_blocked(
    tmp_path, monkeypatch, isolated_settings
):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(service, "hash_file", lambda path: ("f" * 64, 2))
    stored = {}

    class FakeCache:
        def get(self, digest, wanted):
            return None

        def put(self, digest, record):
            stored.update(record)

    monkeypatch.setattr(service, "AnalysisCache", FakeCache)
    monkeypatch.setattr(
        service, "required_verdict", lambda *a, **k: "I suggest not to run this file."
    )
    monkeypatch.setattr(
        service,
        "DetectOS",
        lambda: type("D", (), {"get_os_by_file": lambda self, p: ("Windows", None)})(),
    )
    monkeypatch.setattr(
        service,
        "Engine",
        lambda: type(
            "E",
            (),
            {
                "osint": lambda self, p: ["Flagged"],
                "static_malware_analysis": lambda self, p: [],
                "dynamic_malware_analysis": lambda self, p: ["Skipped"],
            },
        )(),
    )
    monkeypatch.setattr(
        service,
        "AI",
        lambda: type(
            "A", (), {"chat": lambda self, b: {"message": {"content": "flagged"}}}
        )(),
    )

    report = service.analyze(sample, use_osint=True, use_dynamic=False)
    assert report.verdict == "I suggest not to run this file."
    assert stored["blocked"] is True


def test_repair_cache_flags_fixes_old_entries(tmp_path, monkeypatch):
    from corebytes.core.analysis_cache import AnalysisCache

    path = tmp_path / "cache.json"
    store = AnalysisCache(path)
    store.put(
        "a" * 64,
        {
            "file": "a.exe",
            "blocked": False,
            "ai": "flagged by the scanners. I suggest not to run this file.",
        },
    )
    store.put(
        "b" * 64, {"file": "b.exe", "blocked": False, "ai": "You may run this file."}
    )
    monkeypatch.setattr(service, "AnalysisCache", lambda: store)

    assert service.repair_cache_flags() == 1
    assert store.entries()["a" * 64]["blocked"] is True
    assert store.entries()["b" * 64]["blocked"] is False
    assert service.repair_cache_flags() == 0


def test_repair_cache_flags_keeps_behaviour_block_over_clean_static(
    tmp_path, monkeypatch
):
    # Finding #5: a file analysed clean by the scanners and then stopped by
    # the sandbox monitor has both a (benign) static stage and real sandbox
    # findings. The startup repair must not re-derive a clean verdict from
    # the static stage alone and erase the behaviour-earned block.
    from corebytes.core.analysis_cache import AnalysisCache

    store = AnalysisCache(tmp_path / "cache.json")
    store.put(
        "c" * 64,
        {
            "file": "service_sync",
            "stages": ["osint", "static", "dynamic", "sandbox"],
            "static": ["entropy: 7.9 of 8.0 (hint only, non-blocking)"],
            "osint": None,
            "dynamic": None,
            "blocked": True,
            "sandbox": ["honeypot: sample opened decoy invoice_2026_Q4.docx"],
        },
    )
    monkeypatch.setattr(service, "AnalysisCache", lambda: store)

    assert service.repair_cache_flags() == 0
    assert store.entries()["c" * 64]["blocked"] is True


def test_network_evidence_keeps_exact_addresses():
    trace = (
        'sysmon_connect(image="m.exe", destination_ip="149.154.164.13", '
        'destination_port="443")\n'
        'sysmon_connect(image="m.exe", destination_ip="8.8.8.8", destination_port="443")\n'
        "unrelated line\n"
    )
    evidence = service.network_evidence(trace)
    assert len(evidence) == 2
    assert "149.154.164.13" in evidence[0]


def test_executable_sample_gets_exec_bit(tmp_path):
    sample = tmp_path / "Spotify.elf"
    sample.write_bytes(b"ELF")
    sample.chmod(0o644)
    policy = type("P", (), {"fs_read": [str(tmp_path)]})()
    runnable, runnable_policy, cleanup = service._executable_sample(sample, policy)
    assert runnable != sample
    assert os.access(runnable, os.X_OK)
    assert str(runnable.parent) in runnable_policy.fs_read
    cleanup()
    assert not runnable.parent.exists()


def test_analysis_can_be_stopped_between_stages(
    tmp_path, monkeypatch, isolated_settings
):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(service, "Engine", FakeEngine)
    monkeypatch.setattr(service, "hash_file", lambda path: (None, 0))
    monkeypatch.setattr(service, "AnalysisCache", lambda: None)
    seen = []

    with pytest.raises(service.AnalysisCancelled):
        service.analyze(
            sample,
            use_osint=True,
            progress=seen.append,
            cancel=lambda: True,
        )
    assert seen and "Static analysis" in seen[0]


def test_profiles_reserved_and_custom(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    with pytest.raises(ValueError, match="detonate/app/browser"):
        service.validate_profile_name("detonate")
    builtins = service.builtin_profiles()
    assert [p["name"] for p in builtins] == ["detonate", "app", "browser"]
    assert all(p["builtin"] for p in builtins)
    values = dict(builtins[0]["values"])
    path = service.save_profile("AllowNetwork", values)
    assert path.name == "AllowNetwork.toml"
    assert "AllowNetwork" in [p["name"] for p in service.custom_profiles()]
    assert service.delete_profile("AllowNetwork") is True


def test_profile_name_with_space_is_allowed(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    values = dict(service.builtin_profiles()[0]["values"])
    path = service.save_profile("Google Chrome", values)
    assert path.stem == "Google Chrome"
    assert "Google Chrome" in [p["name"] for p in service.custom_profiles()]


def test_profile_rename_from_builtin_to_custom(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    values = dict(service.policy_by_name("app").__dict__)
    path = service.rename_profile("app", "OneNote", values)
    assert path.stem == "OneNote"
    assert not (tmp_path / "app.toml").exists()


def test_profile_rename_keeps_selection_possible(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    values = dict(service.builtin_profiles()[0]["values"])
    service.save_profile("OldName", values)
    values["name"] = "NewName"
    path = service.rename_profile("OldName", "NewName", values)
    assert path.stem == "NewName"
    assert not (tmp_path / "OldName.toml").exists()
    assert "NewName" in [p["name"] for p in service.custom_profiles()]


def test_profile_selection_and_app_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "SANDBOX_CONFIG_FOLDER", tmp_path)
    builtin = service.builtin_profiles()[0]
    service.save_profile("AllowNetwork", dict(builtin["values"]))
    assert service.policy_by_name("AllowNetwork").name == "AllowNetwork"
    assert service.policy_by_name("app").intent == "app"
    path = service.save_app_policy("wireshark", "AllowNetwork")
    assert path.name == "wireshark.toml"
    # A companion policy lives in the Policies section, not the reusable
    # Profiles list, and carries a .trusted marker.
    assert "wireshark" not in [p["name"] for p in service.custom_profiles()]
    assert "wireshark" in [p["name"] for p in service.app_policies()]
    assert (tmp_path / "wireshark.trusted").is_file()
    assert service.delete_app_policy("wireshark") is True
    assert not (tmp_path / "wireshark.toml").exists()
    assert not (tmp_path / "wireshark.trusted").exists()


def test_stop_run_terminates_active_gui_run(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(service, "APPS_DIR", tmp_path)
    monkeypatch.setattr(service.windows_box, "terminate_box", calls.append)
    service.ACTIVE_RUNS["ONENOTE.EXE"] = "corebytes_onenote"
    assert service.stop_run("ONENOTE.EXE") is True
    assert calls == ["corebytes_onenote"]
    assert service.stop_run("ONENOTE.EXE") is False


def test_sandbox_confirmation_can_cancel(tmp_path, monkeypatch):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(
        service, "SandboxHandler", lambda os: pytest.fail("must not run")
    )
    assert service.run_sandbox(sample, confirm=lambda _details: False) is None


def test_sandbox_only_run_skips_analysis_and_cache(tmp_path, monkeypatch):
    """
    A plain 'Run in sandbox' must not call analyze() or touch the cache.
    """
    from corebytes.sandbox.linux.policy import default_policy
    from corebytes.sandbox.result import SandboxResult

    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(
        service.DetectOS, "get_os_by_file", lambda self, p: ("Windows", [])
    )
    monkeypatch.setattr(
        service, "resolve_auto_policy", lambda p, i: default_policy("detonate")
    )
    monkeypatch.setattr(
        service, "_executable_sample", lambda p, pol: (p, pol, lambda: None)
    )
    monkeypatch.setattr(service, "record_gui_run", lambda *a, **k: None)
    monkeypatch.setattr(service, "analyze", lambda p: pytest.fail("must not analyze"))

    class FakeHandler:
        last_result = SandboxResult(
            exit_code=0,
            timed_out=False,
            duration_seconds=1.0,
            backend="sandboxie",
            stopped=False,
        )
        last_output = ""

        def __init__(self, os_name):
            pass

        def run_sandbox(self, *a, **k):
            return 0

    monkeypatch.setattr(service, "SandboxHandler", FakeHandler)
    report = service.run_sandbox(sample, confirm=lambda _d: True)
    assert report is not None
    assert report.sandbox.exit_code == 0
    assert report.cached is False
    assert "Not analyzed" in str(report.osint)


def test_list_and_check_instances(tmp_path, monkeypatch):
    app = tmp_path / "sample"
    app.mkdir()
    (app / service.SANDBOX_INSTANCE_META_NAME).write_text(
        json.dumps(
            {
                "status": "running",
                "pid": 4242,
                "file": "sample.bin",
                "log": str(app / "background.log"),
            }
        )
    )
    (app / "background.log").write_text("one\ntwo\nthree\n")
    monkeypatch.setattr(service, "APPS_DIR", tmp_path)
    instances = service.list_instances()
    assert instances[0]["app"] == "sample"
    text = service.check_instance("sample", lines=2)
    assert "status: running" in text
    assert "two\nthree" in text


def test_cleanup_removes_only_finished_instances(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "APPS_DIR", tmp_path)
    done = tmp_path / "done"
    done.mkdir()
    (done / service.SANDBOX_INSTANCE_META_NAME).write_text(
        json.dumps({"status": "completed"})
    )
    live = tmp_path / "live"
    live.mkdir()
    (live / service.SANDBOX_INSTANCE_META_NAME).write_text(
        json.dumps({"status": "running"})
    )
    result = service.cleanup_instances()
    assert result["removed"] == ["done"]
    assert live.exists()


def test_cleanup_removes_a_derived_lost_entry(tmp_path, monkeypatch):
    """
    A normally-closed app: file still 'running', PID dead -> cleanup.
    """
    monkeypatch.setattr(service, "APPS_DIR", tmp_path)
    stale = tmp_path / "chrome"
    stale.mkdir()
    (stale / service.SANDBOX_INSTANCE_META_NAME).write_text(
        json.dumps({"status": "running", "pid": 4242, "source": "gui"})
    )
    monkeypatch.setattr(service, "pid_alive", lambda pid: False)
    assert service.cleanup_instances()["removed"] == ["chrome"]
    assert not stale.exists()


def test_kill_refuses_a_foreign_pid(tmp_path, monkeypatch):
    app = tmp_path / "evil"
    app.mkdir()
    (app / service.SANDBOX_INSTANCE_META_NAME).write_text(json.dumps({"pid": 4242}))
    monkeypatch.setattr(service, "APPS_DIR", tmp_path)
    monkeypatch.setattr(service, "pid_alive", lambda pid: True)
    monkeypatch.setattr(service, "is_corebytes_worker", lambda pid: False)
    assert service.kill_instance("evil") == 1


def test_api_keys_are_read_when_a_client_is_created(monkeypatch):
    """
    Saving a key in settings must affect the next Engine, not need a restart.
    """
    from corebytes.analysis.dynamic.hybrid_analysis import HybridAnalysis
    from corebytes.osint.virustotal import VirusTotal

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-fresh")
    monkeypatch.setenv("HYBRID_ANALYSIS_API_KEY", "ha-fresh")
    assert VirusTotal().API_KEY == "vt-fresh"
    assert HybridAnalysis()._session.headers["api-key"] == "ha-fresh"


def test_investigation_context_is_compact_for_large_reports():
    """
    A huge static finding must not fill gemma3:1b's 4096-token window.
    """
    big = "High entropy section: .rsrc: \n" + "ips=['1.2.3.4', " * 400
    report = service.AnalysisReport(
        path="sample.exe",
        detected_os="Windows",
        verdict="I suggest not to run this file.",
        ai="x" * 5000,
        static=[big] * 10,
        osint=["trojan.rootkit/msil", "trojan"],
        dynamic=["Anti-Virus Detect: 3\nVerdict: malicious"],
    )
    import json

    facts = json.dumps(report.to_context(), default=str)
    assert len(facts) < 3000
    assert "YARA level:" not in facts  # no YARA dict to summarise here
