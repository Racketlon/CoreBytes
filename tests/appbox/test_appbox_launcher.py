"""Tests for the app-box launcher.

The launcher is exercised with an injected helper client, spawner and registry,
so it runs without bubblewrap, a real app or the privileged helper. The focus is
the orchestration and, above all, the fail-closed paths: the app must never be
run when the helper is unreachable, when it refuses, or when the process cannot
be placed in its cgroup.
"""

from pathlib import Path

import pytest

from corebytes.appbox import BoxRegistry, load_profile
from corebytes.appbox.launcher import LaunchError, launch, resolve_profile_path
from corebytes.config.constants import MIB
from corebytes.sandbox.helper_client import HelperUnavailable

_TEMPLATE = """
schema_version = 1
name = "demo"
display_name = "Demo"
binary = "/usr/bin/demo"
source = "official"
[filesystem]
read_only = ["/usr"]
read_write = []
[network]
mode = "{net}"
{allowlist}
[devices]
gpu = false
audio = false
input = false
[limits]
memory_mb = 1024
pids = 128
cpu_percent = 50
[display]
prefer_wayland = true
allow_x11 = false
"""


def _profile(tmp_path: Path, *, net: str = "off", allowlist: str = ""):
    file = tmp_path / "p.toml"
    file.write_text(_TEMPLATE.format(net=net, allowlist=allowlist))
    return load_profile(file)


class _FakeClient:
    """Records helper calls; optionally raises on start to simulate failure."""

    def __init__(self, start_exc: Exception | None = None) -> None:
        self.started: tuple | None = None
        self.stopped: list[str] = []
        self._start_exc = start_exc

    def start_sandbox(
        self, instance: str, memory_bytes: int, pids: int, cpu_percent: int
    ) -> dict:
        if self._start_exc is not None:
            raise self._start_exc
        self.started = (instance, memory_bytes, pids, cpu_percent)
        return {"kind": "ok"}

    def stop_sandbox(self, instance: str) -> dict:
        self.stopped.append(instance)
        return {"kind": "ok"}


class _DummyProc:
    def wait(self) -> int:
        return 0


def test_successful_launch_sets_up_cgroup_spawns_and_records(tmp_path: Path) -> None:
    client = _FakeClient()
    registry = BoxRegistry(root=tmp_path / "boxes")
    captured: dict = {}

    def spawn(argv, cgroup_procs):
        captured["argv"] = argv
        captured["cgroup_procs"] = cgroup_procs
        return _DummyProc()

    proc = launch(
        _profile(tmp_path),
        client=client,
        registry=registry,
        spawn=spawn,
        cgroup_root="/sys/fs/cgroup/corebytes.slice",
    )

    assert isinstance(proc, _DummyProc)
    # The helper was asked to create the cgroup with the profile's limits.
    assert client.started == ("demo", 1024 * MIB, 128, 50)
    # The process is spawned with the bwrap argv and placed in the box cgroup.
    assert captured["argv"][0] == "bwrap"
    assert captured["argv"][-1] == "/usr/bin/demo"
    assert str(captured["cgroup_procs"]).endswith("corebytes.slice/demo/cgroup.procs")
    # The launch (not the isolation state) is recorded.
    assert registry.status("demo").launched is True
    assert registry.status("demo").isolation_tested is False


def test_helper_unavailable_does_not_launch(tmp_path: Path) -> None:
    client = _FakeClient(start_exc=HelperUnavailable("no socket"))
    registry = BoxRegistry(root=tmp_path / "boxes")
    spawned = False

    def spawn(argv, cgroup_procs):
        nonlocal spawned
        spawned = True
        return _DummyProc()

    with pytest.raises(LaunchError):
        launch(_profile(tmp_path), client=client, registry=registry, spawn=spawn)

    assert spawned is False  # the app was never run
    assert registry.status("demo").launched is False


def test_spawn_failure_tears_down_cgroup_and_fails(tmp_path: Path) -> None:
    client = _FakeClient()
    registry = BoxRegistry(root=tmp_path / "boxes")

    def spawn(argv, cgroup_procs):
        raise OSError("cannot join cgroup")

    with pytest.raises(LaunchError):
        launch(_profile(tmp_path), client=client, registry=registry, spawn=spawn)

    # The cgroup created in step 2 is torn down, and nothing is recorded.
    assert client.stopped == ["demo"]
    assert registry.status("demo").launched is False


def test_allowlist_profile_fails_before_touching_helper(tmp_path: Path) -> None:
    client = _FakeClient()
    profile = _profile(tmp_path, net="allowlist", allowlist='allowlist = ["x.com"]')

    def spawn(argv, cgroup_procs):
        return _DummyProc()

    with pytest.raises(LaunchError):
        launch(profile, client=client, spawn=spawn)

    # The backend refused before the helper was ever asked to make a cgroup.
    assert client.started is None


def test_resolve_profile_path_finds_official_and_rejects_unknown() -> None:
    assert resolve_profile_path("spotify").name == "spotify.toml"
    with pytest.raises(LaunchError):
        resolve_profile_path("does-not-exist")
