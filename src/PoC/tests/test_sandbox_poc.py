"""Unit tests for PoC policy loading and engine argv building."""

import pytest

from PoC.sandbox.policy import Policy, PolicyError
from PoC.sandbox.linux import bwrap_backend, firejail_backend


def test_policy_defaults_are_offline() -> None:
    p = Policy(name="t")
    assert p.network == "none"
    assert p.seccomp == "strict"


def test_policy_rejects_bad_network() -> None:
    with pytest.raises(PolicyError):
        Policy(name="t", network="wifi")


def test_policy_rejects_unknown_key(tmp_path):
    f = tmp_path / "p.toml"
    f.write_text('name = "x"\nnot_a_key = 1\n')
    with pytest.raises(PolicyError, match="unknown keys"):
        Policy.load(f)


def test_bwrap_net_none_unshares_network() -> None:
    p = Policy(name="t").expand_paths()
    argv = bwrap_backend.build_argv(p, "/bin/true", [], None)
    assert "--unshare-all" in argv
    assert "--ro-bind" in argv


def test_bwrap_net_host_keeps_host_network() -> None:
    p = Policy(name="t", network="host").expand_paths()
    argv = bwrap_backend.build_argv(p, "/bin/true", [], None)
    assert "--unshare-all" not in argv
    assert "--unshare-net" not in argv


def test_firejail_offline_flags() -> None:
    p = Policy(name="t").expand_paths()
    argv = firejail_backend.build_argv(p, "/bin/true", [], None)
    assert "--net=none" in argv
    assert "--caps.drop=all" in argv
    assert any(a.startswith("--seccomp.drop=") and "ptrace" in a and "bpf" in a for a in argv)


def test_firejail_injects_hardened_malloc_preload() -> None:
    p = Policy(name="t", malloc="hardened").expand_paths()
    argv = firejail_backend.build_argv(p, "/bin/true", [], "/usr/lib/libhardened_malloc.so")
    assert "--env=LD_PRELOAD=/usr/lib/libhardened_malloc.so" in argv


def test_engine_builds_for_available_backend() -> None:
    from PoC.sandbox.engine import Engine

    cmd, backend = Engine().build_argv(Policy(name="t").expand_paths(), "/bin/true", [])
    assert cmd[-1] == "/bin/true"
    assert backend in ("bwrap", "firejail")


def test_launch_failure_detected_not_silent() -> None:
    """A backend that fails to start must raise, never look like containment."""
    from PoC.sandbox.engine import Engine, SandboxLaunchError
    p = Policy(name="t").expand_paths()
    with pytest.raises(SandboxLaunchError):
        Engine().run(p, "/bin/sh", ["-c", "echo 'bwrap: Creating new namespace failed' >&2; exit 1"])


def test_normal_failure_is_not_launch_failure() -> None:
    """A sample that itself exits non-zero must NOT be classified as launch failure."""
    from PoC.sandbox.engine import Engine, SandboxLaunchError
    p = Policy(name="t").expand_paths()
    r = Engine().run(p, "/bin/sh", ["-c", "echo '[attack] ran fine'; exit 3"])
    assert r.exit_code == 3
    assert "[attack] ran fine" in r.output


def test_policy_resource_limits() -> None:
    p = Policy(name="t")
    assert p.memory_mb == 512 and p.nproc == 200 and p.cpu_seconds == 10
    with pytest.raises(PolicyError):
        Policy(name="t", memory_mb=0)
    with pytest.raises(PolicyError):
        Policy(name="t", nproc=-1)
