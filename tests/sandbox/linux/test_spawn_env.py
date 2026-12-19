"""Tests for the scrubbed bwrap spawn environment.

The one job of this environment is to carry no host secret into a box's
/proc/1/environ: it must hold a PATH (so bwrap is found) and nothing else, and
it must not pick up whatever CoreBytes loaded into os.environ from .env.
"""

import os

from corebytes.sandbox.linux.spawn_env import BWRAP_SPAWN_PATH, bwrap_spawn_env

# The only keys the environment is ever allowed to carry.
_ALLOWED = {"PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}


def test_path_is_the_fixed_constant() -> None:
    """PATH is always present and is the fixed, identity-free constant."""
    assert bwrap_spawn_env()["PATH"] == BWRAP_SPAWN_PATH


def test_only_allowlisted_keys_ever_appear(monkeypatch) -> None:
    """No key outside the small operational allowlist is ever carried."""
    # Seed noise and secrets; none of it may pass through.
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "LEAK-CANARY")
    monkeypatch.setenv("HYBRID_ANALYSIS_API_KEY", "LEAK-CANARY-2")
    monkeypatch.setenv("HOME", "/home/analyst")
    monkeypatch.setenv("USER", "analyst")
    assert set(bwrap_spawn_env()).issubset(_ALLOWED)


def test_does_not_inherit_host_secrets(monkeypatch) -> None:
    """A secret in os.environ never reaches the spawn environment."""
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "LEAK-CANARY")
    monkeypatch.setenv("HYBRID_ANALYSIS_API_KEY", "LEAK-CANARY-2")
    env = bwrap_spawn_env()
    assert "VIRUSTOTAL_API_KEY" not in env
    assert "HYBRID_ANALYSIS_API_KEY" not in env
    assert "LEAK-CANARY" not in "".join(env.values())


def test_operational_passthrough_is_carried_when_present(monkeypatch) -> None:
    """The non-secret vars systemd-run --user needs do pass through."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    env = bwrap_spawn_env()
    assert env["XDG_RUNTIME_DIR"] == "/run/user/1000"
    assert env["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=/run/user/1000/bus"


def test_path_does_not_carry_the_host_value() -> None:
    """The PATH is a fixed constant, not the host's (which can name a home)."""
    # A host PATH with a username-bearing entry must not pass through.
    assert "/home/" not in bwrap_spawn_env()["PATH"]
    # bwrap's usual location is on the fixed PATH, so the box still starts.
    assert "/usr/bin" in bwrap_spawn_env()["PATH"].split(os.pathsep)
