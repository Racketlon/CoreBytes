"""Tests for the fail-closed app-box profile loader.

The shipped official profiles must load, and every validation rule must reject
what it is meant to — a profile is untrusted data, so "fails to load" is the
correct outcome for anything malformed, over-range, unknown or unsafe.
"""

from pathlib import Path

import pytest

from corebytes.appbox import Profile, ProfileError, load_profile

# The official Linux profiles shipped in the repo.
PROFILES_DIR = Path(__file__).resolve().parents[2] / "profiles" / "linux"

_VALID = """
schema_version = 1
name = "demo"
display_name = "Demo App"
binary = "demo"
source = "official"

[filesystem]
read_only = ["/usr"]
read_write = ["~/.corebytes/boxes/demo"]

[network]
mode = "allowlist"
allowlist = ["example.com"]

[devices]
gpu = true

[dbus]
names = ["org.freedesktop.Notifications"]

[limits]
memory_mb = 2048
pids = 256
cpu_percent = 75

[display]
prefer_wayland = true
allow_x11 = false
"""


def _write(tmp_path: Path, text: str) -> Path:
    file = tmp_path / "p.toml"
    file.write_text(text)
    return file


def test_valid_profile_loads_and_resolves(tmp_path: Path) -> None:
    profile = load_profile(_write(tmp_path, _VALID))
    assert isinstance(profile, Profile)
    assert profile.name == "demo"
    assert profile.network.mode == "allowlist"
    assert profile.network.allowlist == ("example.com",)
    assert profile.devices.gpu is True
    # Least privilege: unset device defaults to off.
    assert profile.devices.audio is False
    assert profile.limits.memory_mb == 2048
    # ~ is expanded to an absolute path.
    assert profile.filesystem.read_write[0].is_absolute()
    assert "~" not in str(profile.filesystem.read_write[0])


# Every shipped Linux profile, discovered so a new .toml is tested automatically.
SHIPPED_PROFILES = sorted(p.name for p in PROFILES_DIR.glob("*.toml"))


def test_profiles_dir_is_not_empty() -> None:
    # Guards the glob above: if the folder moved, the parametrized tests would
    # silently pass with zero cases. At minimum the two originals must be here.
    assert {"spotify.toml", "obsidian.toml"} <= set(SHIPPED_PROFILES)


@pytest.mark.parametrize("profile_file", SHIPPED_PROFILES)
def test_shipped_official_profiles_load(profile_file: str) -> None:
    profile = load_profile(PROFILES_DIR / profile_file)
    assert profile.source == "official"
    assert profile.schema_version == 1


@pytest.mark.parametrize("profile_file", SHIPPED_PROFILES)
def test_shipped_profiles_build_a_confined_command(
    profile_file: str, tmp_path: Path
) -> None:
    """Every shipped profile must produce a real bwrap command line.

    This is the cheap, lab-free guard that a profile's declared grants all map
    to buildable bwrap flags (no allowlist-without-proxy over-grant, no unknown
    field slipping through) before anyone detonates it on a VM.
    """
    from corebytes.appbox import build_bwrap_command

    profile = load_profile(PROFILES_DIR / profile_file)
    command = build_bwrap_command(profile, root=tmp_path)
    # bwrap is always the first token, and the app's binary is what gets exec'd.
    assert command[0].endswith("bwrap")
    assert profile.binary in command[-1] or profile.binary in command


def test_schema_version_mismatch_fails_closed(tmp_path: Path) -> None:
    text = _VALID.replace("schema_version = 1", "schema_version = 2")
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_unknown_key_is_rejected(tmp_path: Path) -> None:
    text = _VALID + "\nescape_hatch = true\n"
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_unknown_key_in_table_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace("[devices]\ngpu = true", "[devices]\ngpu = true\nroot = true")
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_bad_name_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace('name = "demo"', 'name = "../evil"')
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_relative_path_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace('read_only = ["/usr"]', 'read_only = ["usr/local"]')
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_traversal_path_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace('read_only = ["/usr"]', 'read_only = ["/usr/../etc"]')
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_out_of_range_limit_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace("cpu_percent = 75", "cpu_percent = 400")
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_allowlist_mode_without_hosts_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace('allowlist = ["example.com"]', "allowlist = []")
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_allowlist_in_wrong_mode_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace('mode = "allowlist"', 'mode = "off"')
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_bool_where_int_expected_is_rejected(tmp_path: Path) -> None:
    text = _VALID.replace("pids = 256", "pids = true")
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, text))


def test_invalid_toml_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ProfileError):
        load_profile(_write(tmp_path, "this is not = valid = toml"))


def test_missing_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ProfileError):
        load_profile(tmp_path / "nope.toml")
