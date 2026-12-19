"""Tests for the Windows app-box backend (pure translation layer).

These run on any OS: the backend builds settings, a command and a limit dict and
touches no live Sandboxie. The focus mirrors the Linux backend's argv pinning -
a confinement line changing is a deliberate, reviewed diff - plus the fail-closed
refusal of a network mode that cannot yet be enforced.
"""

from pathlib import Path

import pytest

from corebytes.appbox import load_profile
from corebytes.appbox.backend_windows import (
    AppBoxWindowsError,
    app_box_name,
    box_settings,
    build_start_command,
    job_object_limits,
)
from corebytes.config.constants import MIB

_TEMPLATE = """
schema_version = 1
name = "{name}"
display_name = "{display}"
binary = "C:\\\\Program Files\\\\Demo\\\\demo.exe"
source = "official"
[filesystem]
read_only = {read_only}
read_write = {read_write}
[network]
mode = "{net}"
{allowlist}
[devices]
gpu = false
audio = false
input = false
[limits]
memory_mb = 2048
pids = 256
cpu_percent = 75
[display]
prefer_wayland = false
allow_x11 = true
"""


def _profile(
    tmp_path: Path,
    *,
    name: str = "demo",
    display: str = "Demo App",
    net: str = "on",
    allowlist: str = "",
    read_only: str = '["/usr"]',
    read_write: str = "[]",
):
    file = tmp_path / "p.toml"
    file.write_text(
        _TEMPLATE.format(
            name=name,
            display=display,
            net=net,
            allowlist=allowlist,
            read_only=read_only,
            read_write=read_write,
        )
    )
    return load_profile(file)


def test_box_name_is_prefixed_and_section_safe(tmp_path: Path) -> None:
    profile = _profile(tmp_path, name="my-app")
    name = app_box_name(profile)
    assert name == "corebytesapp_my_app"  # hyphen -> underscore, prefixed
    # Section-name charset only.
    assert all(c.isalnum() or c == "_" for c in name)


def test_box_settings_persistent_and_least_privilege(tmp_path: Path) -> None:
    profile = _profile(tmp_path, net="on")
    lines = box_settings(profile)
    assert lines[0] == "[corebytesapp_demo]"
    assert "Enabled=y" in lines
    assert "DropAdminRights=y" in lines
    # Persistent box: never disposable.
    assert not any(line.startswith("AutoDelete") for line in lines)
    # Network on: no block line.
    assert not any("NetworkAccess" in line for line in lines)


def test_box_settings_offline_raises_the_wall(tmp_path: Path) -> None:
    profile = _profile(tmp_path, net="off")
    lines = box_settings(profile)
    assert "NetworkAccess=*,Block" in lines


def test_box_settings_translate_path_grants(tmp_path: Path) -> None:
    profile = _profile(tmp_path, read_only='["/usr"]', read_write='["/srv/media"]')
    lines = box_settings(profile)
    # read_write -> write-through grant, read_only -> read-only grant.
    assert any(line.startswith("OpenFilePath=") for line in lines)
    assert any(line.startswith("ReadFilePath=") for line in lines)


def test_allowlist_fails_closed(tmp_path: Path) -> None:
    profile = _profile(
        tmp_path, net="allowlist", allowlist='allowlist = ["example.com"]'
    )
    with pytest.raises(AppBoxWindowsError):
        box_settings(profile)


def test_start_command_uses_box_and_silent(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    command = build_start_command(Path("C:/Sandbox/Start.exe"), profile, ["--x"])
    assert command[1] == "/box:corebytesapp_demo"
    assert "/silent" in command
    # No /wait (it wedges repeat launches on the benchmark build).
    assert "/wait" not in command
    # The app binary and its args are passed through, binary before args.
    assert command[-1] == "--x"
    assert any("demo.exe" in part for part in command)


def test_job_object_limits_mirror_the_profile(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    limits = job_object_limits(profile)
    assert limits == {
        "memory_bytes": 2048 * MIB,
        "active_process_limit": 256,
        "cpu_percent": 75,
    }
