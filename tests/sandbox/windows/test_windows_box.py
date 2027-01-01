"""
Tests for the Windows Sandboxie box module.
The box command construction and the ini bookkeeping are tested as pure
operations; every subprocess call is faked, so the tests never touch a
real Sandboxie install (the same policy the bwrap backend tests follow).
"""

import subprocess as std_subprocess
from pathlib import Path

import pytest

from corebytes.config import configs
from corebytes.sandbox.windows import box
from corebytes.sandbox.windows.box import (
    SandboxieMissing,
    _closed_path_blocks_sample,
    box_name,
    build_start_command,
    ensure_box,
    find_start_exe,
    plant_honeypots,
)


class TestDiscovery:
    def test_first_existing_candidate_wins(self, tmp_path):
        fake = tmp_path / "Start.exe"
        fake.write_text("binary")
        missing = tmp_path / "Elsewhere" / "Start.exe"
        assert find_start_exe((missing, fake)) == fake

    def test_no_install_raises_with_a_honest_message(self):
        with pytest.raises(SandboxieMissing):
            find_start_exe((Path(r"C:\not\installed\Start.exe"),))


class TestBoxName:
    def test_prefix_sanitation_and_digest(self):
        # The driver's Box_IsValidName admits only A-Z a-z 0-9 _ in a
        # section name; hyphens would make the whole ini unparseable
        # (SBIE1405 + "Invalid box name parameter" at every launch).
        # The digest of the full name survives the cap so two policies
        # cannot merge into one box section.
        digest = box.policy_fingerprint("sample-evil.exe")[:8]
        # The readable part is clipped to leave room for the 8-hex digest
        # inside the driver's 32-character section-name limit.
        assert box_name("sample-evil.exe") == (
            box.BOX_PREFIX + "sample_evil_e_" + digest
        )
        assert " " not in box_name("two words")
        assert "-" not in box_name("x-y-z.exe")

    def test_shared_prefix_does_not_merge_boxes(self):
        # Parallel detonations: two names sharing the first 22 characters
        # used to truncate to the same box and let one run rewrite the
        # other's network wall / terminate its processes.
        a = box_name("malware_" + "A" * 22 + "XX")
        b = box_name("malware_" + "A" * 22 + "YY")
        assert a != b
        assert len(a) <= box.BOX_NAME_MAX and len(b) <= box.BOX_NAME_MAX

    def test_name_is_capped(self):
        assert len(box_name("a" * 80)) <= box.BOX_NAME_MAX


class TestBoxedImagePaths:
    def test_boxed_copy_path_shape(self, monkeypatch):
        # The boxed image is the sample's launch path re-rooted into
        # the box's file tree: C:\Sandbox\<user>\<box>\Drive\<drive>.
        # The trace tail needs this spelling or the sample's own
        # process-create never joins the ancestry tree.
        monkeypatch.setattr(box.getpass, "getuser", lambda: "slanp")
        # Finding #9: one seed per copy-root candidate, so a box on any
        # candidate volume is still admitted to the tree. Pin the candidates
        # here (conftest otherwise redirects them to a temp folder).
        from pathlib import PureWindowsPath

        monkeypatch.setattr(
            box,
            "SANDBOXIE_COPY_ROOT_CANDIDATES",
            (PureWindowsPath(r"C:\Sandbox"), PureWindowsPath(r"D:\Sandbox")),
        )
        seeds = box.boxed_image_paths(
            r"C:\Users\slanp\Downloads\Malware\abc\abc.exe",
            "corebytes_sample_abc",
        )
        tail = r"\slanp\corebytes_sample_abc\Drive\C\Users\slanp\Downloads\Malware\abc\abc.exe"
        assert (r"C:\Sandbox" + tail).lower() in seeds
        assert (r"D:\Sandbox" + tail).lower() in seeds
        assert len(seeds) == 2

    def test_unc_path_yields_no_seed(self):
        assert box.boxed_image_paths(r"\\server\share\x.exe", "corebytes_x") == ()

    def test_empty_drive_yields_no_seed(self):
        assert box.boxed_image_paths("x.exe", "corebytes_x") == ()


class TestIni:
    def _fake_config(self, monkeypatch, tmp_path, existing: str = ""):
        ini = tmp_path / "Sandboxie.ini"
        ini.write_text(existing, encoding="utf-8")
        monkeypatch.setattr(box, "find_config_folder", lambda folder=None: tmp_path)
        runs: list[list[str]] = []

        def fake_run(command, *args, **kwargs):
            runs.append(list(command))
            return type(
                "Completed", (), {"returncode": 0, "stdout": b"", "stderr": b""}
            )

        monkeypatch.setattr(box.subprocess, "run", fake_run)
        monkeypatch.setattr(
            box, "find_start_exe", lambda candidates=None: tmp_path / "Start.exe"
        )
        return ini, runs

    def test_missing_section_is_appended_and_reloaded(self, monkeypatch, tmp_path):
        ini, runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        created = ensure_box("corebytes-sample-x", offline=True, auto_delete=True)
        assert created is True
        text = ini.read_text(encoding="utf-8")
        assert "[corebytes-sample-x]" in text
        assert box.BOX_OFFLINE_LINE in text
        assert "AutoDelete=y" in text
        # DropAdminRights is deliberately off by default: on the
        # benchmark Windows build its settings value hangs the boxed
        # spawn inside the launcher handshake (see box.DROP_ADMIN_
        # RIGHTS); confinement does not depend on it.
        assert "DropAdminRights" not in text
        # Enabled=y must be present: the driver's Conf_IsBoxEnabled
        # treats a section without it as an unenabled box and Start.exe
        # then fails the launch with "Invalid box name parameter".
        assert "Enabled=y" in text
        # /reload is what makes the driver see a new section, and it is
        # triggered through the resolved Start.exe only.
        assert runs and runs[0][0].endswith("Start.exe") and runs[0][1:] == ["/reload"]

    def test_utf16_config_is_not_corrupted_on_append(self, monkeypatch, tmp_path):
        # Sandboxie-Plus writes Sandboxie.ini as UTF-16 on a fresh install.
        # Reading it as UTF-8 and writing the box section back as UTF-8 used
        # to interleave the UTF-16 NUL high bytes into the file, which the
        # driver rejected at /reload with "SBIE1405 ... syntax error". The
        # BOM-aware reader must decode it cleanly and the write normalises the
        # whole file to UTF-8 (no replacement chars, no embedded NULs).
        existing = (
            "[GlobalSettings]\r\n"
            "DefaultBox=DefaultBox\r\n"
            "EditAdminOnly=n\r\n"
            "\r\n"
            "[UserSettings_0A1B]\r\n"
            "SbieCtrl_AutoStartAgent=SandMan.exe\r\n"
            "\r\n"
            "[DefaultBox]\r\n"
            "Enabled=y\r\n"
            "ConfigLevel=9\r\n"
            "AutoRecover=y\r\n"
            "BlockNetworkFiles=y\r\n"
        )
        ini = tmp_path / "Sandboxie.ini"
        # UTF-16 LE with a BOM, exactly how Sandboxie-Plus writes it.
        ini.write_bytes(existing.encode("utf-16"))
        monkeypatch.setattr(box, "find_config_folder", lambda folder=None: tmp_path)
        monkeypatch.setattr(box.subprocess, "run", lambda *a, **k: None)
        monkeypatch.setattr(
            box, "find_start_exe", lambda candidates=None: tmp_path / "Start.exe"
        )

        ensure_box("corebytes-sample-x", offline=True, auto_delete=True)

        # The file must now decode strictly as UTF-8 - a corrupt mixed-encoding
        # write would raise here or carry replacement chars / NULs.
        text = ini.read_text(encoding="utf-8")
        assert "\ufffd" not in text  # no decode-replacement damage
        assert "\x00" not in text  # no interleaved UTF-16 high bytes
        # The user's own config survived the round-trip intact.
        assert "[GlobalSettings]" in text
        assert "ConfigLevel=9" in text
        # The CoreBytes box section was appended cleanly.
        assert "[corebytes-sample-x]" in text
        assert "Enabled=y" in text
        assert box.BOX_OFFLINE_LINE in text

    def test_new_section_has_no_policy_comment(self, monkeypatch, tmp_path):
        # Sandboxie on the FLARE-VM rejected even a ";" line above the
        # header with SBIE1405. Ownership now lives in the hashed box
        # name; the ini must only contain settings and the old managed
        # marker comment that was always accepted.
        ini, _runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box("corebytes-new-box", offline=True, auto_delete=True)
        text = ini.read_text(encoding="utf-8")
        assert "CoreBytes policy" not in text
        assert ";" not in text.split("[corebytes-new-box]", 1)[1]

    def test_detonate_box_closes_profile_paths(self, monkeypatch, tmp_path):
        ini, _runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box(
            "corebytes-det",
            offline=True,
            auto_delete=True,
            intent="detonate",
            sample_path=tmp_path / "sample.exe",
        )
        text = ini.read_text(encoding="utf-8")
        assert "ClosedFilePath=" in text
        # Finding #24: Downloads is a closed user folder like the rest. The
        # sample here lives in tmp_path (not Downloads), so Downloads is fully
        # closed; the sample's own parent is never closed (that would deny
        # execution) and is re-opened read-only instead.
        assert f"ClosedFilePath={Path.home() / 'Downloads'}" in text
        assert f"ClosedFilePath={Path.home() / 'Documents'}" in text
        # CoreBytes' own home is closed too: ~/.corebytes holds .env with the
        # API keys, so a detonated sample must not read the operator's secrets
        # off disk (invariant 10, the disk twin of the environment leak).
        assert f"ClosedFilePath={Path.home() / '.corebytes'}" in text
        assert f"ClosedFilePath={tmp_path}" not in text
        assert f"ReadFilePath={tmp_path}" in text
        assert "OpenFilePath=" not in text

    def test_detonate_sample_in_downloads_keeps_it_readonly(
        self, monkeypatch, tmp_path
    ):
        """
        Finding #24: a sample that lives in Downloads must still launch -
        Downloads is not closed for it (Sandboxie cannot exec under a
        ClosedFilePath) but is re-opened READ-ONLY, so writes there are
        still blocked.
        """
        downloads = Path.home() / "Downloads"
        monkeypatch.setattr(box, "find_config_folder", lambda folder=None: tmp_path)
        ini, _runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box(
            "corebytes-det",
            offline=True,
            auto_delete=True,
            intent="detonate",
            sample_path=downloads / "sample.exe",
        )
        text = ini.read_text(encoding="utf-8")
        # Downloads is the sample's parent here: not closed, but read-only.
        assert f"ClosedFilePath={downloads}" not in text
        assert f"ReadFilePath={downloads}" in text
        # Other user folders stay fully closed.
        assert f"ClosedFilePath={Path.home() / 'Documents'}" in text
        assert "OpenFilePath=" not in text

    def test_detonate_sample_under_program_files_stays_executable(
        self, monkeypatch, tmp_path
    ):
        """
        A sample living under C:\\Program Files must stay runnable. The extra
        hardening closes C:\\Program Files, but Sandboxie cannot execute a
        binary under a ClosedFilePath, so an ancestor of the sample must be
        left open (regression: the box used to close C:\\Program Files
        unconditionally, so a browser there detonated nothing - only the
        Sandboxie services ever appeared in the box).
        """
        # The guard is the unit under test; verify it directly with Windows
        # paths (PureWindowsPath parses forward slashes identically on any OS,
        # and compares case-insensitively like Windows itself).
        pf = Path("C:/Program Files")
        chrome_dir = Path("C:/Program Files/Google/Chrome/Application")
        # An ancestor of the sample (and the exact folder) must NOT be closed.
        assert _closed_path_blocks_sample(pf, chrome_dir) is True
        assert _closed_path_blocks_sample(chrome_dir, chrome_dir) is True
        # Case-insensitive, like Windows.
        assert _closed_path_blocks_sample(Path("c:/program files"), chrome_dir) is True
        # A sibling tree and a sample elsewhere are unaffected (still closed).
        assert (
            _closed_path_blocks_sample(Path("C:/Program Files (x86)"), chrome_dir)
            is False
        )
        assert _closed_path_blocks_sample(pf, Path("C:/Windows/System32")) is False
        # No sample path: nothing to protect, never blocks.
        assert _closed_path_blocks_sample(pf, None) is False

    def test_detonate_sample_in_a_closed_subfolder_stays_executable(
        self, monkeypatch, tmp_path
    ):
        """
        A sample in a SUBFOLDER of a closed profile path (e.g.
        Downloads\\unpacked\\s.exe) must still launch: closing Downloads - an
        ancestor - would deny its execution. The old exact-match guard only
        skipped the sample's own folder, so a subfolder sample was wrongly
        blocked.
        """
        sub = Path.home() / "Downloads" / "unpacked"
        monkeypatch.setattr(box, "find_config_folder", lambda folder=None: tmp_path)
        ini, _runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box(
            "corebytes-det",
            offline=True,
            auto_delete=True,
            intent="detonate",
            sample_path=sub / "sample.exe",
        )
        text = ini.read_text(encoding="utf-8")
        # Downloads is an ancestor of the sample: must not be closed.
        assert f"ClosedFilePath={Path.home() / 'Downloads'}" not in text
        # Unrelated user folders stay fully closed.
        assert f"ClosedFilePath={Path.home() / 'Documents'}" in text

    def test_reuse_box_refreshes_stale_sample_grant(self, monkeypatch, tmp_path):
        """A reused box must re-open the CURRENT sample, not a previous file."""
        ini, runs = self._fake_config(
            monkeypatch,
            tmp_path,
            "[DefaultBox]\n\n[corebytes-same]\nEnabled=y\n"
            "OpenFilePath=C:\\old\\first.exe\n",
        )
        ensure_box(
            "corebytes-same",
            offline=True,
            auto_delete=True,
            intent="detonate",
            sample_path=tmp_path / "second.exe",
        )
        text = ini.read_text(encoding="utf-8")
        assert "OpenFilePath=C:\\old\\first.exe" not in text
        assert f"ReadFilePath={tmp_path}" in text
        assert "OpenFilePath=" not in text
        assert runs  # config was reloaded after the repair

    def test_reuse_box_removes_a_closure_above_the_sample(self, monkeypatch, tmp_path):
        """
        A reused box may carry a ClosedFilePath ABOVE the new sample (e.g.
        C:\\Program Files kept from the hardening set, now holding the sample).
        Sandboxie cannot execute a binary under a ClosedFilePath, so the repair
        must strip any closure at or above the sample's parent - not only one
        that exactly equals it - or the detonation launches nothing.
        """
        sub = tmp_path / "app" / "bin"
        ini, _runs = self._fake_config(
            monkeypatch,
            tmp_path,
            "[DefaultBox]\n\n[corebytes-same]\nEnabled=y\n"
            f"ClosedFilePath={tmp_path}\n",
        )
        ensure_box(
            "corebytes-same",
            offline=True,
            auto_delete=True,
            intent="detonate",
            sample_path=sub / "sample.exe",
        )
        text = ini.read_text(encoding="utf-8")
        # The ancestor closure is removed; the sample's own folder is read-only.
        assert f"ClosedFilePath={tmp_path}" not in text
        assert f"ReadFilePath={sub}" in text

    def test_app_box_keeps_the_normal_view(self, monkeypatch, tmp_path):
        ini, _runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box("corebytes-app", offline=False, auto_delete=False, intent="app")
        assert "ClosedFilePath=" not in ini.read_text(encoding="utf-8")

    def test_existing_section_is_left_untouched(self, monkeypatch, tmp_path):
        # Already in the fully-correct offline state: the box wall is up AND
        # the global WFP switch is on (finding #25), so there is nothing to
        # repair and no /reload storm.
        original = (
            "[GlobalSettings]\n"
            + box.BOX_WFP_GLOBAL_LINE
            + "\n\n[DefaultBox]\n\n[corebytes-sample-x]\nEnabled=y\n"
            + box.BOX_OFFLINE_LINE
            + "\nTrustedUser=me\n"
        )
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        created = ensure_box("corebytes-sample-x", offline=True, auto_delete=True)
        assert created is False
        assert ini.read_text(encoding="utf-8") == original
        # A stable box must not cause a /reload storm on every run.
        assert runs == []

    def test_open_box_gets_the_network_wall_for_an_offline_policy(
        self, monkeypatch, tmp_path
    ):
        # network "none" means the wall: a box created before the
        # policy was tightened (or by an older build, whose offline
        # mapping never fired) must not keep running with full
        # network access. The repair injects the wall and reloads.
        original = "[DefaultBox]\n\n[corebytes-sample-x]\nEnabled=y\nTrustedUser=me\n"
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        created = ensure_box("corebytes-sample-x", offline=True, auto_delete=True)
        assert created is False
        text = ini.read_text(encoding="utf-8")
        assert box.BOX_OFFLINE_LINE in text
        assert "TrustedUser=me" in text
        assert runs and runs[0][1:] == ["/reload"]

    def test_walled_box_loses_the_wall_for_a_host_policy(self, monkeypatch, tmp_path):
        original = (
            "[DefaultBox]\n\n[corebytes-sample-x]\nEnabled=y\n"
            + box.BOX_OFFLINE_LINE
            + "\n"
        )
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        created = ensure_box("corebytes-sample-x", offline=False, auto_delete=True)
        assert created is False
        text = ini.read_text(encoding="utf-8")
        assert box.BOX_OFFLINE_LINE not in text
        assert "Enabled=y" in text
        assert runs and runs[0][1:] == ["/reload"]

    def test_offline_box_enables_global_wfp(self, monkeypatch, tmp_path):
        # finding #25: NetworkAccess=*,Block is only kernel-enforced with the
        # global WFP switch on; without it a sample bypasses the user-mode
        # hook with a direct syscall. A new offline box turns WFP on.
        ini, runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box("corebytes-sample-x", offline=True, auto_delete=True)
        text = ini.read_text(encoding="utf-8")
        assert "[GlobalSettings]" in text
        assert box.BOX_WFP_GLOBAL_LINE in text
        assert box.BOX_OFFLINE_LINE in text

    def test_global_wfp_is_forced_on_when_user_disabled(self, monkeypatch, tmp_path):
        # Fail-closed: a stale/user NetworkEnableWFP=n must not leave the
        # offline wall bypassable - CoreBytes forces it back to y.
        original = "[GlobalSettings]\nNetworkEnableWFP=n\n\n[DefaultBox]\n"
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        ensure_box("corebytes-sample-x", offline=True, auto_delete=True)
        text = ini.read_text(encoding="utf-8")
        assert "NetworkEnableWFP=y" in text
        assert "NetworkEnableWFP=n" not in text

    def test_host_policy_does_not_enable_wfp(self, monkeypatch, tmp_path):
        # A network-granting policy has no wall to enforce, so it must not
        # switch the global kernel wall on.
        ini, runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box("corebytes-sample-x", offline=False, auto_delete=False)
        text = ini.read_text(encoding="utf-8")
        assert box.BOX_WFP_SETTING not in text

    def test_detonate_box_renders_drop_admin(self, monkeypatch, tmp_path):
        # finding #26: a detonate policy strips the boxed sample's admin
        # token (the 1.19.1 launch wedge is gone), via the drop_admin field.
        ini, runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box(
            "corebytes-sample-x",
            offline=True,
            auto_delete=True,
            intent="detonate",
            drop_admin=True,
        )
        text = ini.read_text(encoding="utf-8")
        assert "DropAdminRights=y" in text

    def test_reused_box_gains_drop_admin_when_policy_asks(self, monkeypatch, tmp_path):
        original = "[DefaultBox]\n\n[corebytes-sample-x]\nEnabled=y\n"
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        ensure_box(
            "corebytes-sample-x", offline=False, auto_delete=False, drop_admin=True
        )
        text = ini.read_text(encoding="utf-8")
        assert "DropAdminRights=y" in text

    def test_reused_box_loses_drop_admin_when_policy_declines(
        self, monkeypatch, tmp_path
    ):
        original = (
            "[DefaultBox]\n\n[corebytes-sample-x]\nEnabled=y\nDropAdminRights=y\n"
        )
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        ensure_box(
            "corebytes-sample-x", offline=False, auto_delete=False, drop_admin=False
        )
        text = ini.read_text(encoding="utf-8")
        assert "DropAdminRights=y" not in text

    def test_legacy_section_gets_enabled_line_patched_in(self, monkeypatch, tmp_path):
        # Box sections created before Enabled=y became a base setting
        # are dead boxes: the driver's Conf_IsBoxEnabled rejects them
        # at every launch ("Invalid box name parameter"). Exactly the
        # Enabled line is repaired - the user's lines stay untouched.
        original = "[DefaultBox]\n\n[corebytes-sample-x]\nTrustedUser=me\n"
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        created = ensure_box("corebytes-sample-x", offline=True, auto_delete=True)
        assert created is False
        text = ini.read_text(encoding="utf-8")
        lines = text.splitlines()
        header = lines.index("[corebytes-sample-x]")
        assert lines[header + 2] == "Enabled=y" or "Enabled=y" in text
        assert "TrustedUser=me" in text
        # The offline wall is repaired in the same pass: a legacy box
        # must not stay open under a network-none policy.
        assert "AutoDelete" not in text and box.BOX_OFFLINE_LINE in text
        assert runs and runs[0][0].endswith("Start.exe") and runs[0][1:] == ["/reload"]

    def test_launch_bricking_drop_admin_rights_line_is_stripped(
        self, monkeypatch, tmp_path
    ):
        # The 5.74.0 on Windows-26200 wedge: a box section with
        # DropAdminRights=y never starts its boxed process. The line
        # leaves CoreBytes box sections symmetrically (same reload, no
        # user box is touched) and comes back when the switch flips.
        original = (
            "[DefaultBox]\n\n"
            "[corebytes-sample-x]\n"
            "Enabled=y\n"
            "DropAdminRights=y\n"
            "TrustedUser=me\n\n"
            "[DefaultBox2]\n"
            "DropAdminRights=y\n"
        )
        ini, runs = self._fake_config(monkeypatch, tmp_path, original)
        created = ensure_box("corebytes-sample-x", offline=True, auto_delete=True)
        assert created is False
        text = ini.read_text(encoding="utf-8")
        # Only the DefaultBox2 user line keeps DropAdminRights; the
        # CoreBytes box lost its copy, keeps Enabled=y, its own user
        # lines and (this policy is offline) the network wall.
        assert text.count("DropAdminRights=y") == 1
        assert (
            "[corebytes-sample-x]\n"
            + box.BOX_OFFLINE_LINE
            + "\nEnabled=y\nTrustedUser=me"
            in text
        )
        assert runs and runs[0][1:] == ["/reload"]

        # Sections the caller never named (a user box, DefaultBox)
        # stay untouched.
        monkeypatch.setattr(box, "DROP_ADMIN_RIGHTS", True)
        ensure_box("corebytes-sample-x", offline=False, auto_delete=False)
        text = ini.read_text(encoding="utf-8")
        assert "[DefaultBox2]" in text and "DropAdminRights=y" in text

    def test_persistent_box_gets_no_autodelete(self, monkeypatch, tmp_path):
        ini, _runs = self._fake_config(monkeypatch, tmp_path, "[DefaultBox]\n")
        ensure_box("corebytes-app", offline=False, auto_delete=False)
        text = ini.read_text(encoding="utf-8")
        assert "AutoDelete" not in text
        assert box.BOX_OFFLINE_LINE not in text


class TestHoneypotPlanting:
    """
    The decoys must exist in the box view or the detector is dead.
    """

    def test_decoys_land_in_the_box_profile_view(self, tmp_path):
        planted = plant_honeypots(
            "corebytes-sample-x", copy_roots=(tmp_path / "Sandbox",)
        )
        assert planted, "no root was usable - the detector could never fire"
        decoy_names = {p.rsplit("/", 1)[-1] for p in configs.SANDBOX_HONEYPOT_FILES}
        for path in planted:
            # The profile mapping is user\current\<profile path>: the
            # sample sees Documents\..., the host profile never does.
            assert "user" in path.parts and "current" in path.parts
            assert path.name in decoy_names
            assert path.read_text(encoding="utf-8") == configs.SANDBOX_HONEYPOT_CONTENT

    def test_unusable_roots_answer_empty_not_raise(self):
        blocked = Path("/proc/corebytes-cannot-write-here")
        assert plant_honeypots("corebytes-sample-x", copy_roots=(blocked,)) == []

    def test_second_root_is_tried(self, tmp_path):
        blocked = Path("/proc/corebytes-cannot-write-here")
        planted = plant_honeypots(
            "corebytes-sample-x", copy_roots=(blocked, tmp_path / "Sandbox")
        )
        assert planted


class TestCommand:
    def test_start_command_shape(self, tmp_path):
        start = Path(r"C:\Program Files\Sandboxie-Plus\Start.exe")
        launcher = Path(r"C:\Malware\cb_box_launcher.exe")
        env_args = ["--set", "SystemRoot=C:\\Windows", "--set", "PATH=C:\\Windows"]
        command = build_start_command(
            start,
            "corebytes-x",
            launcher,
            r"C:\Malware\s.exe",
            ["--x"],
            env_args,
        )
        # No cmd wrapper: cmd quoting plus an output redirection
        # deadlocks the sandboxed console plumbing (verified on the VM
        # with 5.73.8 and 5.74.0); the caller hands Popen the redirect
        # file handle instead. The box target is the launcher, not the
        # sample: it scrubs the registry-rebuilt environment the box
        # would otherwise hand the sample (see spawn_env).
        assert command[0] == str(start)
        assert "/box:corebytes-x" in command
        # No /wait on purpose: its completion signal wedges for every
        # launch after the first on the benchmark Windows build (the
        # boxed process then never even starts); the watch loop polls
        # /listpids instead (see sandbox._run_watched).
        assert "/silent" in command
        assert "/wait" not in command
        # The launcher is the box target (immediately after /silent) and
        # its --set env args sit before the "--" separator; the sample and
        # its own argv come strictly after "--", so a sample argument can
        # never be read as a launcher option.
        assert command[command.index("/silent") + 1] == str(launcher)
        sep = command.index("--")
        assert "--set" in command[:sep]
        assert "SystemRoot=C:\\Windows" in command[:sep]
        assert command[sep + 1] == r"C:\Malware\s.exe"
        assert command[sep + 2] == "--x"
        assert "cmd" not in command and ">" not in command

    @pytest.mark.parametrize(
        "command_tail",
        [["/terminate"], ["delete_sandbox_silent"]],
    )
    def test_kill_and_cleanup_go_through_start(
        self, monkeypatch, tmp_path, command_tail
    ):
        monkeypatch.setattr(
            box, "find_start_exe", lambda candidates=None: tmp_path / "Start.exe"
        )
        runs: list[list[str]] = []

        def fake_run(command, *args, **kwargs):
            runs.append(list(command))
            return type(
                "Completed", (), {"returncode": 0, "stdout": b"", "stderr": b""}
            )

        monkeypatch.setattr(box.subprocess, "run", fake_run)
        fake_start = tmp_path / "Start.exe"
        fake_start.write_text("binary")
        if command_tail[0] == "/terminate":
            box.terminate_box("cb", fake_start)
        else:
            box.delete_box_contents("cb", fake_start)
        assert runs[-1][1:] == ["/box:cb", *command_tail]

    def test_list_pids_drops_the_count_line(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            box, "find_start_exe", lambda candidates=None: tmp_path / "Start.exe"
        )

        def fake_run(command, *args, **kwargs):
            return type(
                "Completed",
                (),
                {"returncode": 0, "stdout": b"3\n4242\n4243\n4244\n", "stderr": b""},
            )

        monkeypatch.setattr(std_subprocess, "run", fake_run)
        assert box.list_box_pids("cb", tmp_path / "Start.exe") == [4242, 4243, 4244]

    def test_sample_only_filters_the_services_cluster(self, monkeypatch, tmp_path):
        # /listpids on 5.74.0 totals the box services cluster that
        # stays resident for the box lifetime (SandboxieRpcSs,
        # SandboxieDcomLaunch, Start.exe bridges) plus pids that are
        # already gone; the run-over oracle must see the sample's own
        # processes only.
        monkeypatch.setattr(
            box, "find_start_exe", lambda candidates=None: tmp_path / "Start.exe"
        )
        answers = {
            "/listpids": b"7\n3000\n4000\n5000\n6000\n",
            "tasklist": b'"win_evil.exe","4000","\r\n"'
            b'"Start.exe","5000","\r\n"'
            b'"SandboxieRpcSs.exe","3000","\r\n"',
        }

        def fake_run(command, *args, **kwargs):
            payload = (
                answers["tasklist"]
                if command[0] == "tasklist"
                else answers["/listpids"]
            )
            return type(
                "Completed",
                (),
                {"returncode": 0, "stdout": payload, "stderr": b""},
            )

        monkeypatch.setattr(std_subprocess, "run", fake_run)
        start = tmp_path / "Start.exe"
        # Unfiltered: the raw box list (the launch detector's old view).
        assert box.list_box_pids("cb", start) == [3000, 4000, 5000, 6000]
        # Sample-only: the services cluster and the dead pid drop out
        # - pid 6000 is long gone, it has no live image.
        assert box.list_box_pids("cb", start, sample_only=True) == [4000]

    def test_sample_named_like_infra_is_not_hidden(self, monkeypatch, tmp_path):
        """
        Finding #8: a sample whose image merely CONTAINS 'start.exe' or
        'sandboxie' (e.g. restart.exe, my_sandboxie.exe) must still count as
        the sample - only an exact 'start.exe' or a 'Sandboxie*' prefix is
        infrastructure. Otherwise the box reads empty while the sample runs.
        """
        monkeypatch.setattr(
            box, "find_start_exe", lambda candidates=None: tmp_path / "Start.exe"
        )
        answers = {
            "/listpids": b"4\n3000\n4000\n5000\n",
            "tasklist": b'"restart.exe","4000","\r\n"'
            b'"my_sandboxie.exe","5000","\r\n"'
            b'"Start.exe","3000","\r\n"',
        }

        def fake_run(command, *args, **kwargs):
            payload = (
                answers["tasklist"]
                if command[0] == "tasklist"
                else answers["/listpids"]
            )
            return type(
                "Completed",
                (),
                {"returncode": 0, "stdout": payload, "stderr": b""},
            )

        monkeypatch.setattr(std_subprocess, "run", fake_run)
        start = tmp_path / "Start.exe"
        # The real launcher (3000) is dropped; both infra-lookalike samples
        # (restart.exe, my_sandboxie.exe) survive the filter.
        assert box.list_box_pids("cb", start, sample_only=True) == [4000, 5000]

    def test_sample_only_falls_back_to_the_raw_list_without_tasklist(
        self, monkeypatch, tmp_path
    ):
        monkeypatch.setattr(
            box, "find_start_exe", lambda candidates=None: tmp_path / "Start.exe"
        )
        answers = [b"2\n111\n222\n", None]

        def fake_run(command, *args, **kwargs):
            if command[0] == "tasklist":
                raise OSError("tasklist is gone")
            payload, answers[0] = answers[0], None
            return type(
                "Completed",
                (),
                {"returncode": 0, "stdout": payload, "stderr": b""},
            )

        monkeypatch.setattr(std_subprocess, "run", fake_run)
        # Without image evidence, an honest "stuck" beats a false
        # "finished": the unfiltered list is returned.
        assert box.list_box_pids("cb", tmp_path / "Start.exe", sample_only=True) == [
            111,
            222,
        ]
