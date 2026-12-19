"""Tests for the app-box launcher.

The launcher is exercised with an injected helper client, spawner and registry,
so it runs without bubblewrap, a real app or the privileged helper. The focus is
the orchestration and, above all, the fail-closed paths: the app must never be
run when the helper is unreachable, when it refuses the cgroup, or when it
refuses to place the process in the cgroup. The spawner returns ``(process,
release)``; the launcher must call ``attach_process`` *before* ``release`` so the
process is capped before it execs the app.
"""

from pathlib import Path

import pytest

from corebytes.appbox import BoxRegistry, load_profile
from corebytes.appbox.launcher import LaunchError, launch, resolve_profile_path
from corebytes.config.constants import MIB
from corebytes.sandbox.helper_client import HelperError, HelperUnavailable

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
    """Records helper calls; optionally raises on a chosen step."""

    def __init__(
        self,
        start_exc: Exception | None = None,
        attach_exc: Exception | None = None,
    ) -> None:
        self.started: tuple | None = None
        self.attached: tuple | None = None
        self.stopped: list[str] = []
        self._start_exc = start_exc
        self._attach_exc = attach_exc

    def start_sandbox(
        self, instance: str, memory_bytes: int, pids: int, cpu_percent: int
    ) -> dict:
        if self._start_exc is not None:
            raise self._start_exc
        self.started = (instance, memory_bytes, pids, cpu_percent)
        return {"kind": "ok"}

    def attach_process(self, instance: str, pid: int) -> dict:
        if self._attach_exc is not None:
            raise self._attach_exc
        self.attached = (instance, pid)
        return {"kind": "ok"}

    def stop_sandbox(self, instance: str) -> dict:
        self.stopped.append(instance)
        return {"kind": "ok"}


class _DummyProc:
    """A stand-in box process with a pid and a recorded kill()."""

    def __init__(self, pid: int = 4242) -> None:
        self.pid = pid
        self.killed = False

    def kill(self) -> None:
        self.killed = True

    def wait(self) -> int:
        return 0


def _recording_spawn(events: list[str], proc: _DummyProc | None = None):
    """Build a spawn that records ordering and returns (proc, release)."""
    proc = proc or _DummyProc()

    def spawn(argv):
        events.append("spawn")

        def release() -> None:
            events.append("release")

        return proc, release

    return spawn, proc


def test_successful_launch_attaches_before_release_and_records(
    tmp_path: Path,
) -> None:
    client = _FakeClient()
    registry = BoxRegistry(root=tmp_path / "boxes")
    events: list[str] = []
    captured: dict = {}

    proc = _DummyProc(pid=777)

    def spawn(argv):
        captured["argv"] = argv
        events.append("spawn")

        def release() -> None:
            events.append("release")

        return proc, release

    returned = launch(_profile(tmp_path), client=client, registry=registry, spawn=spawn)

    assert returned is proc
    # The helper was asked to create the cgroup with the profile's limits.
    assert client.started == ("demo", 1024 * MIB, 128, 50)
    # The helper placed *this* process in the cgroup.
    assert client.attached == ("demo", 777)
    # The bwrap argv reached the spawner.
    assert captured["argv"][0] == "bwrap"
    assert captured["argv"][-1] == "/usr/bin/demo"
    # Crucially: the process is attached to the cgroup BEFORE the gate is
    # released, so it is capped before it execs the app.
    assert events == ["spawn", "release"]
    assert client.attached is not None
    # The launch (not the isolation state) is recorded.
    assert registry.status("demo").launched is True
    assert registry.status("demo").isolation_tested is False


def test_helper_unavailable_does_not_launch(tmp_path: Path) -> None:
    client = _FakeClient(start_exc=HelperUnavailable("no socket"))
    registry = BoxRegistry(root=tmp_path / "boxes")
    events: list[str] = []
    spawn, _ = _recording_spawn(events)

    with pytest.raises(LaunchError):
        launch(_profile(tmp_path), client=client, registry=registry, spawn=spawn)

    assert events == []  # the app was never even spawned
    assert registry.status("demo").launched is False


def test_attach_failure_kills_process_and_tears_down(tmp_path: Path) -> None:
    client = _FakeClient(attach_exc=HelperError("not your process"))
    registry = BoxRegistry(root=tmp_path / "boxes")
    events: list[str] = []
    proc = _DummyProc()
    spawn, _ = _recording_spawn(events, proc)

    with pytest.raises(LaunchError):
        launch(_profile(tmp_path), client=client, registry=registry, spawn=spawn)

    # The gated process is killed, the gate released (nothing left blocked), and
    # the cgroup torn down; nothing is recorded as launched.
    assert proc.killed is True
    assert "release" in events
    assert client.stopped == ["demo"]
    assert registry.status("demo").launched is False


def test_spawn_failure_tears_down_cgroup_and_fails(tmp_path: Path) -> None:
    client = _FakeClient()
    registry = BoxRegistry(root=tmp_path / "boxes")

    def spawn(argv):
        raise OSError("cannot spawn")

    with pytest.raises(LaunchError):
        launch(_profile(tmp_path), client=client, registry=registry, spawn=spawn)

    # The cgroup created in step 2 is torn down, and nothing is recorded.
    assert client.stopped == ["demo"]
    assert client.attached is None
    assert registry.status("demo").launched is False


def test_allowlist_profile_fails_before_touching_helper(tmp_path: Path) -> None:
    client = _FakeClient()
    profile = _profile(tmp_path, net="allowlist", allowlist='allowlist = ["x.com"]')
    events: list[str] = []
    spawn, _ = _recording_spawn(events)

    with pytest.raises(LaunchError):
        launch(profile, client=client, spawn=spawn)

    # The backend refused before the helper was ever asked to make a cgroup.
    assert client.started is None
    assert events == []


def test_resolve_profile_path_finds_official_and_rejects_unknown() -> None:
    assert resolve_profile_path("spotify").name == "spotify.toml"
    with pytest.raises(LaunchError):
        resolve_profile_path("does-not-exist")


def test_gated_spawn_does_not_leak_host_secrets_to_the_box(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The gated spawn runs the box with a scrubbed env, not CoreBytes' own.

    The gate shell execs bwrap in the same pid, so bwrap is PID 1 inside the
    box and its /proc/1/environ is readable there; inheriting os.environ would
    hand the box every secret we hold (an API key from .env among them). The
    "box argv" here is a harmless command that records its own environment, so
    we see exactly what the spawned process runs with: the scrubbed PATH, and
    none of the seeded secret.
    """
    from corebytes.appbox.launcher import _gated_bwrap_spawn
    from corebytes.sandbox.linux.spawn_env import BWRAP_SPAWN_PATH

    # A secret like the ones config.env loads into os.environ from .env.
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "LEAK-CANARY-DO-NOT-ESCAPE")
    dump = tmp_path / "environ.bin"
    # Stand in for the bwrap argv: dump this process's own environment, which
    # is exactly what the gate shell exec'd it with.
    recorder = ["/bin/sh", "-c", f"cat /proc/self/environ > {dump}"]

    process, release = _gated_bwrap_spawn(recorder)
    release()  # open the gate so the recorder execs and writes its environ
    assert process.wait(timeout=5) == 0

    captured = dump.read_bytes()
    assert b"LEAK-CANARY-DO-NOT-ESCAPE" not in captured
    assert b"VIRUSTOTAL_API_KEY" not in captured
    # The box is still spawnable: only a secret-free PATH survives.
    assert f"PATH={BWRAP_SPAWN_PATH}".encode() in captured
    # The spawn cwd is neutral, so the launcher's project dir does not leak as
    # PWD into /proc/1/environ (the host username with it).
    assert b"PWD=/home/" not in captured


def test_run_cli_warns_on_x11_but_still_launches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from corebytes.appbox import launcher

    profile_file = tmp_path / "p.toml"
    profile_file.write_text(
        _TEMPLATE.format(net="off", allowlist="").replace(
            "allow_x11 = false", "allow_x11 = true"
        )
    )
    monkeypatch.setattr(launcher, "resolve_profile_path", lambda name: profile_file)
    # No userns warning noise for this test; isolate the X11 path.
    monkeypatch.setattr(launcher, "userns_restriction_hint", lambda: None)

    class _Proc:
        def wait(self) -> int:
            return 0

    launched: list[str] = []

    def _fake_launch(profile, args):  # type: ignore[no-untyped-def]
        launched.append(profile.name)
        return _Proc()

    monkeypatch.setattr(launcher, "launch", _fake_launch)
    monkeypatch.setattr(launcher, "_safe_stop", lambda client, name: None)

    assert launcher.run_cli(["--profile", "demo"]) == 0
    # The app still ran (warn, never block), and the warning was shown.
    assert launched == ["demo"]
    assert "allows X11" in capsys.readouterr().err
