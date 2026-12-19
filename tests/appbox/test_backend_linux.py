"""Argv-pinning tests for the Linux app-box bwrap backend.

The command line is the confinement, so these tests pin the security-relevant
shape of it: locked-down base flags, a private home, network only when the
profile opts in, devices only when declared, and a fail-closed refusal for a
layer that is not built yet. They assert on the argv; nothing is executed.
"""

from pathlib import Path

import pytest

from corebytes.appbox import (
    AppBoxError,
    build_bwrap_command,
    helper_limits,
    load_profile,
)
from corebytes.config.constants import MIB

_TEMPLATE = """
schema_version = 1
name = "demo"
display_name = "Demo"
binary = "/usr/bin/demo"
source = "official"

[filesystem]
read_only = ["/opt/demo"]
read_write = []

[network]
mode = "{net}"
{allowlist}

[devices]
gpu = {gpu}
audio = false
input = false

[limits]
memory_mb = 2048
pids = 256
cpu_percent = 75

[display]
prefer_wayland = true
allow_x11 = false
"""


def _profile(tmp_path, *, net="off", gpu="false", allowlist=""):
    text = _TEMPLATE.format(net=net, gpu=gpu, allowlist=allowlist)
    file = tmp_path / "p.toml"
    file.write_text(text)
    return load_profile(file)


def _pairs(cmd: list[str], flag: str) -> list[str]:
    """Return the argument following each occurrence of ``flag``."""
    return [cmd[i + 1] for i, tok in enumerate(cmd) if tok == flag and i + 1 < len(cmd)]


def test_base_is_locked_down(tmp_path: Path) -> None:
    cmd = build_bwrap_command(_profile(tmp_path), root=tmp_path / "boxes")
    for flag in ("--unshare-all", "--unshare-user", "--die-with-parent", "--clearenv"):
        assert flag in cmd
    # Capabilities are always dropped.
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
    # The binary comes last.
    assert cmd[-1] == "/usr/bin/demo"


def test_hostname_is_neutral_not_the_host(tmp_path: Path) -> None:
    # The box must not leak the real host name: bwrap is given an explicit,
    # neutral hostname (a new UTS namespace alone would inherit the host's).
    from corebytes.config.constants import BOX_HOSTNAME

    cmd = build_bwrap_command(_profile(tmp_path), root=tmp_path / "boxes")
    assert BOX_HOSTNAME in _pairs(cmd, "--hostname")


def test_private_home_is_bound(tmp_path: Path) -> None:
    boxes = tmp_path / "boxes"
    cmd = build_bwrap_command(_profile(tmp_path), root=boxes)
    # /home is a tmpfs and the box home is bound in at /home/<name>.
    assert "--tmpfs" in cmd and "/home" in _pairs(cmd, "--tmpfs")
    # --bind <host home> /home/demo  (a triple: source then dest).
    host_home = str(boxes / "demo" / "home")
    i = cmd.index(host_home)
    assert cmd[i - 1] == "--bind" and cmd[i + 1] == "/home/demo"
    assert (boxes / "demo" / "home").is_dir()
    # HOME points at the in-box home (as a --setenv value), never the host home.
    assert "/home/demo" in cmd


def test_network_off_has_no_share_net(tmp_path: Path) -> None:
    cmd = build_bwrap_command(_profile(tmp_path, net="off"), root=tmp_path / "b")
    assert "--share-net" not in cmd


def test_network_on_shares_net(tmp_path: Path) -> None:
    cmd = build_bwrap_command(_profile(tmp_path, net="on"), root=tmp_path / "b")
    assert "--share-net" in cmd


def test_network_allowlist_fails_closed(tmp_path: Path) -> None:
    profile = _profile(tmp_path, net="allowlist", allowlist='allowlist = ["x.com"]')
    with pytest.raises(AppBoxError):
        build_bwrap_command(profile, root=tmp_path / "b")


def test_declared_readonly_path_is_bound(tmp_path: Path) -> None:
    cmd = build_bwrap_command(_profile(tmp_path), root=tmp_path / "b")
    assert "/opt/demo" in _pairs(cmd, "--ro-bind-try")


def test_gpu_only_when_declared(tmp_path: Path) -> None:
    off = build_bwrap_command(_profile(tmp_path, gpu="false"), root=tmp_path / "b1")
    assert "/dev/dri" not in _pairs(off, "--dev-bind-try")
    on = build_bwrap_command(_profile(tmp_path, gpu="true"), root=tmp_path / "b2")
    assert "/dev/dri" in _pairs(on, "--dev-bind-try")


def test_seccomp_flag_added_when_path_given(tmp_path: Path) -> None:
    cmd = build_bwrap_command(
        _profile(tmp_path), root=tmp_path / "b", seccomp_path="/x.bpf"
    )
    assert "@SECCOMP_FD@" in _pairs(cmd, "--seccomp")


def test_dbus_socket_bound_only_with_names(tmp_path: Path) -> None:
    # The template declares no dbus names, so a provided socket is not bound.
    cmd = build_bwrap_command(
        _profile(tmp_path), root=tmp_path / "b", dbus_socket="/run/proxy/bus"
    )
    assert "/run/proxy/bus" not in _pairs(cmd, "--ro-bind")


def test_helper_limits_convert_units(tmp_path: Path) -> None:
    limits = helper_limits(_profile(tmp_path))
    assert limits == {
        "memory_bytes": 2048 * MIB,
        "pids": 256,
        "cpu_percent": 75,
    }
