"""Tests for the confined UPX unpacker (analysis.static.packer_unpacker).

upx is not required on the test host: detection and every fail-closed path are
exercised directly, and the success path is driven with a stubbed subprocess so
the confinement shape and output handling are pinned without running upx. Live
unpacking is validated separately in the lab (where upx and real UPX samples
exist).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from corebytes.analysis.static import packer_unpacker
from corebytes.analysis.static.packer_unpacker import (
    _BOX_OUT_NAME,
    _BOX_SAMPLE_PATH,
    UnpackResult,
    _build_unpack_argv,
    is_upx_packed,
    unpack,
)
from corebytes.config.configs import (
    PACKER_MAX_UNPACK_BYTES,
    UPX_BANNER,
    UPX_MAGIC,
)


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #


def test_is_upx_packed_needs_both_markers(tmp_path: Path) -> None:
    both = _write(tmp_path / "a", b"MZ" + UPX_MAGIC + b"...." + UPX_BANNER + b"!!")
    magic_only = _write(tmp_path / "b", b"MZ" + UPX_MAGIC + b"nothing else")
    banner_only = _write(tmp_path / "c", b"MZ" + UPX_BANNER + b"nothing else")
    neither = _write(tmp_path / "d", b"MZ" + b"ordinary pe bytes")

    assert is_upx_packed(both) is True
    assert is_upx_packed(magic_only) is False
    assert is_upx_packed(banner_only) is False
    assert is_upx_packed(neither) is False


def test_is_upx_packed_unreadable_is_false(tmp_path: Path) -> None:
    # A path that cannot be read must fail closed to "not unpackable".
    assert is_upx_packed(tmp_path / "does-not-exist") is False


# --------------------------------------------------------------------------- #
# Confinement shape of the bwrap command
# --------------------------------------------------------------------------- #


def test_unpack_argv_is_confined(tmp_path: Path) -> None:
    sample = tmp_path / "sample.exe"
    out_dir = tmp_path / "out"
    argv = _build_unpack_argv("/usr/bin/upx", sample, out_dir)

    # No network, no capabilities, its own namespaces, dies with parent.
    assert "--unshare-all" in argv
    assert "--die-with-parent" in argv
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    # Network is never re-shared for an unpack box.
    assert "--share-net" not in argv

    # The sample appears exactly once, as a READ-ONLY bind source mapped to the
    # fixed in-box path (never --bind, never a upx argument).
    si = argv.index(str(sample))
    assert argv[si - 1] == "--ro-bind"
    assert argv[si + 1] == _BOX_SAMPLE_PATH
    assert argv.count(str(sample)) == 1

    # Only the output dir is writable.
    assert argv[argv.index("--bind") + 1] == str(out_dir)

    # upx is handed the FIXED in-box path, not the host path, as its input.
    assert argv[-1] == _BOX_SAMPLE_PATH
    assert "-d" in argv and f"/out/{_BOX_OUT_NAME}" in argv


# --------------------------------------------------------------------------- #
# unpack(): fail-closed paths
# --------------------------------------------------------------------------- #


def test_unpack_non_upx_file_is_not_packed(tmp_path: Path) -> None:
    sample = _write(tmp_path / "plain", b"MZ just a normal binary")
    result = unpack(sample, tmp_path)
    assert result == UnpackResult(
        packer=None,
        unpacked_path=None,
        reason="not-packed",
        packed_size=sample.stat().st_size,
    )


def _upx_sample(tmp_path: Path) -> Path:
    return _write(
        tmp_path / "packed.exe",
        b"MZ" + UPX_MAGIC + b"payload" + UPX_BANNER + b"1.0",
    )


def test_unpack_upx_absent_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(packer_unpacker.shutil, "which", lambda name: None)
    result = unpack(_upx_sample(tmp_path), tmp_path)
    assert result.packer == "upx"
    assert result.unpacked_path is None
    assert result.reason == "upx-unavailable"


def test_unpack_bwrap_absent_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # upx present, bwrap missing: refuse to run upx on hostile bytes unconfined.
    monkeypatch.setattr(
        packer_unpacker.shutil,
        "which",
        lambda name: "/usr/bin/upx" if name == "upx" else None,
    )
    result = unpack(_upx_sample(tmp_path), tmp_path)
    assert result.unpacked_path is None
    assert result.reason == "bwrap-unavailable"


def _both_tools(name: str) -> str:
    return f"/usr/bin/{name}"


def test_unpack_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(packer_unpacker.shutil, "which", _both_tools)
    out_path = tmp_path / _BOX_OUT_NAME

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        out_path.write_bytes(b"MZ the real unpacked payload")
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(packer_unpacker.subprocess, "run", fake_run)
    result = unpack(_upx_sample(tmp_path), tmp_path)
    assert result.reason == "ok"
    assert result.unpacked_path == out_path
    assert result.unpacked_size == out_path.stat().st_size


def test_unpack_upx_refused_is_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # upx exits non-zero on a tampered/forged header; no output file produced.
    monkeypatch.setattr(packer_unpacker.shutil, "which", _both_tools)

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        return subprocess.CompletedProcess(argv, 1, b"", b"CantUnpackException")

    monkeypatch.setattr(packer_unpacker.subprocess, "run", fake_run)
    result = unpack(_upx_sample(tmp_path), tmp_path)
    assert result.unpacked_path is None
    assert result.reason == "upx-refused"


def test_unpack_oversize_is_discarded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(packer_unpacker.shutil, "which", _both_tools)
    # Pretend the output is one byte over the cap without writing that much.
    monkeypatch.setattr(packer_unpacker, "PACKER_MAX_UNPACK_BYTES", 8)
    out_path = tmp_path / _BOX_OUT_NAME

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        out_path.write_bytes(b"0123456789")  # 10 bytes > cap of 8
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(packer_unpacker.subprocess, "run", fake_run)
    result = unpack(_upx_sample(tmp_path), tmp_path)
    assert result.unpacked_path is None
    assert result.reason == "oversize"
    assert not out_path.exists()  # the bomb output was discarded


def test_unpack_timeout_is_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(packer_unpacker.shutil, "which", _both_tools)

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        raise subprocess.TimeoutExpired(argv, 20.0)

    monkeypatch.setattr(packer_unpacker.subprocess, "run", fake_run)
    result = unpack(_upx_sample(tmp_path), tmp_path)
    assert result.unpacked_path is None
    assert result.reason == "timeout"


def test_cap_constant_is_positive() -> None:
    # Sanity: the bomb guard must be a real positive cap.
    assert PACKER_MAX_UNPACK_BYTES > 0
