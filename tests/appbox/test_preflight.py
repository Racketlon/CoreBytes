"""Tests for the advisory app-box userns preflight.

The check must warn on a restricted host, stay quiet on an unrestricted one, and
never warn when a setuid bwrap would make the box work anyway - it is advisory,
so a false alarm is a real cost.
"""

from pathlib import Path

from corebytes.appbox.preflight import userns_restriction_hint


def _sysctl(tmp_path: Path, name: str, value: str) -> Path:
    file = tmp_path / name
    file.write_text(value + "\n")
    return file


def test_no_hint_when_unrestricted(tmp_path: Path) -> None:
    apparmor = _sysctl(tmp_path, "apparmor", "0")
    clone = _sysctl(tmp_path, "clone", "1")
    assert (
        userns_restriction_hint(
            apparmor_sysctl=apparmor, clone_sysctl=clone, bwrap_path=None
        )
        is None
    )


def test_hint_when_apparmor_restricts(tmp_path: Path) -> None:
    apparmor = _sysctl(tmp_path, "apparmor", "1")
    clone = _sysctl(tmp_path, "clone", "1")
    hint = userns_restriction_hint(
        apparmor_sysctl=apparmor, clone_sysctl=clone, bwrap_path=None
    )
    assert hint is not None
    assert "user namespaces" in hint


def test_hint_when_clone_disabled(tmp_path: Path) -> None:
    # Debian-style: the AppArmor knob is absent, userns clone is turned off.
    apparmor = tmp_path / "missing"  # does not exist -> no AppArmor restriction
    clone = _sysctl(tmp_path, "clone", "0")
    hint = userns_restriction_hint(
        apparmor_sysctl=apparmor, clone_sysctl=clone, bwrap_path=None
    )
    assert hint is not None


def test_no_hint_when_bwrap_is_setuid(tmp_path: Path) -> None:
    # A restricted host, but a setuid bwrap bypasses the restriction, so quiet.
    apparmor = _sysctl(tmp_path, "apparmor", "1")
    clone = _sysctl(tmp_path, "clone", "1")
    fake_bwrap = tmp_path / "bwrap"
    fake_bwrap.write_text("#!/bin/sh\n")
    fake_bwrap.chmod(0o4755)  # setuid bit set
    assert (
        userns_restriction_hint(
            apparmor_sysctl=apparmor,
            clone_sysctl=clone,
            bwrap_path=str(fake_bwrap),
        )
        is None
    )


def test_absent_knobs_mean_no_hint(tmp_path: Path) -> None:
    # Neither knob exists (older kernel): nothing to warn about.
    assert (
        userns_restriction_hint(
            apparmor_sysctl=tmp_path / "a",
            clone_sysctl=tmp_path / "b",
            bwrap_path=None,
        )
        is None
    )
