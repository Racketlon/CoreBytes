"""Tests for the scrubbed Windows box-spawn environment.

These pin the security contract of :func:`sandbox_spawn_env` and its command-line
rendering :func:`launcher_env_args`: the box launcher hands the sample a minimal,
secret-free and identity-free environment. That is what keeps CoreBytes' API keys
(and the per-session identity vars) out of the box. The registry environment
Sandboxie re-injects at run time is closed by the launcher itself (it clears that
and re-execs the sample with exactly these variables); that end-to-end closure is
validated on the lab guest, while these function-level tests pin the allowlist
and its argv form. They run on any platform - the function builds its result from
a monkeypatched ``os.environ``, never from the real host.
"""

import os

import pytest

from corebytes.config.constants import WINDOWS_BOX_LAUNCHER_NAME
from corebytes.sandbox.windows.spawn_env import (
    _DEFAULT_SYSTEMROOT,
    _FIXED_PATHEXT,
    box_launcher_source,
    launcher_env_args,
    sandbox_spawn_env,
)


@pytest.fixture
def host_like_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace os.environ with a realistic, secret-bearing Windows environment.

    Summary:
        Seeds the host variables a real detonation would hold - OS facts, a
        PATH that names the analyst's home, identity variables, and the two
        CoreBytes API keys - so each test can prove what does and does not cross
        into the box.

    Args:
        monkeypatch (pytest.MonkeyPatch): Pytest's environment patcher.

    Returns:
        None.
    """
    fake = {
        "SystemRoot": r"C:\Windows",
        "SystemDrive": "C:",
        "NUMBER_OF_PROCESSORS": "8",
        "PROCESSOR_ARCHITECTURE": "AMD64",
        "ProgramData": r"C:\ProgramData",
        "ProgramFiles": r"C:\Program Files",
        # Host PATH that leaks the analyst's home - must not survive.
        "PATH": r"C:\Users\analyst\tools;C:\Windows\system32",
        # Identity - none of these may cross into the box.
        "USERNAME": "analyst",
        "USERPROFILE": r"C:\Users\analyst",
        "USERDOMAIN": "LABDOMAIN",
        "COMPUTERNAME": "FLARE-VM",
        "APPDATA": r"C:\Users\analyst\AppData\Roaming",
        "LOCALAPPDATA": r"C:\Users\analyst\AppData\Local",
        "LOGONSERVER": r"\\FLARE-VM",
        "TEMP": r"C:\Users\analyst\AppData\Local\Temp",
        "TMP": r"C:\Users\analyst\AppData\Local\Temp",
        # Operator secrets - the whole point of the fix (invariant 10).
        "VIRUSTOTAL_API_KEY": "LEAK-CANARY-VT-DO-NOT-ESCAPE",
        "HYBRID_ANALYSIS_API_KEY": "LEAK-CANARY-HA-DO-NOT-ESCAPE",
    }
    monkeypatch.setattr(os, "environ", fake)


def test_no_secret_crosses_into_the_box(host_like_environ: None) -> None:
    """No API key or secret value appears anywhere in the spawn environment."""
    env = sandbox_spawn_env()
    joined = "\n".join(f"{key}={value}" for key, value in env.items())
    assert "VIRUSTOTAL_API_KEY" not in env
    assert "HYBRID_ANALYSIS_API_KEY" not in env
    assert "LEAK-CANARY" not in joined


def test_no_host_identity_crosses_into_the_box(host_like_environ: None) -> None:
    """Username, machine name and user paths are absent from the box env."""
    env = sandbox_spawn_env()
    joined = "\n".join(f"{key}={value}" for key, value in env.items())
    for leaked in (
        "USERNAME",
        "USERPROFILE",
        "USERDOMAIN",
        "COMPUTERNAME",
        "APPDATA",
        "LOCALAPPDATA",
        "LOGONSERVER",
    ):
        assert leaked not in env
    # The analyst's name must not appear even inside a carried value.
    assert "analyst" not in joined
    assert "FLARE-VM" not in joined


def test_path_is_a_fixed_system_path_not_the_host_one(
    host_like_environ: None,
) -> None:
    """PATH is rebuilt from SystemRoot, never the host's user-bearing PATH."""
    env = sandbox_spawn_env()
    assert r"C:\Users\analyst\tools" not in env["PATH"]
    assert env["PATH"].startswith(r"C:\Windows\system32")
    assert r"C:\Windows\System32\Wbem" in env["PATH"]


def test_temp_is_neutral_not_the_users_temp(host_like_environ: None) -> None:
    """TEMP/TMP point under the Windows root, not the username-bearing host temp."""
    env = sandbox_spawn_env()
    assert env["TEMP"] == r"C:\Windows\Temp"
    assert env["TMP"] == r"C:\Windows\Temp"


def test_essential_os_vars_are_present(host_like_environ: None) -> None:
    """The box still has what a Windows process needs to start and run."""
    env = sandbox_spawn_env()
    assert env["SystemRoot"] == r"C:\Windows"
    assert env["windir"] == r"C:\Windows"
    assert env["COMSPEC"] == r"C:\Windows\system32\cmd.exe"
    assert env["PATHEXT"] == _FIXED_PATHEXT
    assert env["OS"] == "Windows_NT"
    # Safe machine facts are carried through when the host sets them.
    assert env["NUMBER_OF_PROCESSORS"] == "8"
    assert env["PROCESSOR_ARCHITECTURE"] == "AMD64"
    assert env["SystemDrive"] == "C:"


def test_only_allowlisted_keys_appear(host_like_environ: None) -> None:
    """The result is a strict allowlist - nothing unexpected leaks in."""
    allowed = {
        "SystemRoot",
        "windir",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "OS",
        "TEMP",
        "TMP",
        "SystemDrive",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_IDENTIFIER",
        "PROCESSOR_LEVEL",
        "PROCESSOR_REVISION",
        "ProgramData",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "CommonProgramW6432",
        "ALLUSERSPROFILE",
        "PUBLIC",
        "DriverData",
    }
    assert set(sandbox_spawn_env()).issubset(allowed)


def test_fails_safe_without_systemroot(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no SystemRoot set, the function still returns a usable root."""
    monkeypatch.setattr(os, "environ", {})
    env = sandbox_spawn_env()
    assert env["SystemRoot"] == _DEFAULT_SYSTEMROOT
    assert env["PATH"].startswith(_DEFAULT_SYSTEMROOT)


def test_returns_a_fresh_dict_each_call(host_like_environ: None) -> None:
    """A caller mutating the result never affects the next spawn."""
    first = sandbox_spawn_env()
    first["PATH"] = "tampered"
    assert sandbox_spawn_env()["PATH"] != "tampered"


def test_launcher_env_args_match_the_spawn_env(host_like_environ: None) -> None:
    """Every spawn-env variable becomes one --set NAME=VALUE pair, in order."""
    env = sandbox_spawn_env()
    args = launcher_env_args()
    # A flat [--set, K=V, --set, K=V, ...] list, two tokens per variable.
    assert len(args) == 2 * len(env)
    assert args[::2] == ["--set"] * len(env)
    rebuilt = dict(pair.split("=", 1) for pair in args[1::2])
    assert rebuilt == env


def test_launcher_env_args_carry_no_secret_or_identity(
    host_like_environ: None,
) -> None:
    """The launcher command line names neither a secret nor the analyst."""
    blob = "\n".join(launcher_env_args())
    assert "LEAK-CANARY" not in blob
    assert "analyst" not in blob
    assert "FLARE-VM" not in blob


def test_launcher_env_args_split_on_first_equals_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A value containing '=' stays intact (the launcher splits on first '=')."""
    monkeypatch.setattr(os, "environ", {"SystemRoot": r"C:\Windows"})
    # PATHEXT has no '=', but assert the join form is robust for any value: the
    # pair must reparse to the exact (name, value) even if value held an '='.
    args = launcher_env_args()
    for pair in args[1::2]:
        name, value = pair.split("=", 1)
        assert sandbox_spawn_env()[name] == value


def test_box_launcher_source_is_the_packaged_binary() -> None:
    """The launcher source resolves to the packaged bin/ binary by name."""
    source = box_launcher_source()
    assert source.name == WINDOWS_BOX_LAUNCHER_NAME
    assert source.parent.name == "bin"
    # It lives inside the windows sandbox package, next to spawn_env.
    assert source.parent.parent.name == "windows"
