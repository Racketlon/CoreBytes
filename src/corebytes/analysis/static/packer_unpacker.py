"""Confined UPX unpacker: reveal a packed sample's real payload for static analysis.

CoreBytes already *detects* packers as hints (``PEFileAnalyzer.get_packer_hints``
with ``PACKER_SECTION_NAMES``). This module adds the step the maintainer asked
for: when a sample is UPX-packed, unpack it so the static analysers (entropy,
strings, IoC, YARA) see the *real* payload instead of a compressed blob — which
turns a weak "it's packed" hint into a precise reading of what is inside.

**Why the unpack is confined.** ``upx -d`` runs upx's decompressor over
attacker-controlled bytes, and upx has had memory-safety CVEs. So the unpack runs
inside a throwaway bubblewrap box with no network, a read-only system view, the
sample bound read-only and a single writable output dir — never on the host
(CLAUDE.md §1 "no confinement weakening", §8 "the parts that touch hostile
bytes"). A crafted packed file that exploits upx reaches only that box.

**Guardrails (CLAUDE.md invariants).**

- Unpacking is **preprocessing, never a verdict mover** (invariant 5): it only
  reveals more bytes for the existing analysers and trusted scanners to judge.
  This module computes no verdict and sets no trusted marker.
- It **fails closed** (invariant 8): a missing upx or bwrap, a non-zero exit
  (upx refuses a tampered/forged header), a timeout, an over-size output (a
  decompression bomb) or any other error returns a result with ``unpacked_path``
  ``None``. The caller then analyses the packed bytes and never reports "clean"
  off a failed unpack.
- The Python ↔ Rust boundary is untouched (invariant 9): this is plain Python
  orchestration around an external tool.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from corebytes.config.configs import (
    PACKER_MAX_UNPACK_BYTES,
    PACKER_UNPACK_TIMEOUT_SECONDS,
    UPX_BANNER,
    UPX_MAGIC,
)

# Where the sample and the unpacked output are bound inside the throwaway box.
# Fixed paths keep the confined command line free of any sample-derived string
# (CLAUDE.md invariant 11's spirit: never build a command from sample input).
_BOX_SAMPLE_PATH = "/in/sample"
_BOX_OUT_DIR = "/out"
_BOX_OUT_NAME = "unpacked"


@dataclass(frozen=True)
class UnpackResult:
    """The outcome of a UPX unpack attempt.

    Attributes:
        packer (str | None): The detected packer (``"upx"``) or ``None`` when the
            sample is not recognised as UPX-packed.
        unpacked_path (Path | None): Path to the unpacked payload on success,
            else ``None`` (every failure mode — fail closed).
        reason (str): A short, non-sensitive code describing the outcome
            (``"ok"``, ``"not-packed"``, ``"upx-unavailable"``,
            ``"bwrap-unavailable"``, ``"upx-refused"``, ``"timeout"``,
            ``"oversize"``, ``"error"``). Shown as context, never trusted.
        packed_size (int): Size of the input file in bytes.
        unpacked_size (int): Size of the unpacked payload in bytes (0 on failure).
    """

    packer: str | None
    unpacked_path: Path | None
    reason: str
    packed_size: int = 0
    unpacked_size: int = 0


def is_upx_packed(file_path: Path) -> bool:
    """Report whether a file is UPX-packed.

    Looks for *both* the UPX magic and the UPX stub banner anywhere in the file.
    Requiring both keeps a stray ``UPX!`` byte sequence in unrelated data from
    being mistaken for a UPX container. This is a cheap byte scan that works for
    PE and ELF alike, independent of any format parser.

    Args:
        file_path (Path): Path to the candidate file.

    Returns:
        bool: True if the file carries both UPX markers, else False (including
            when the file cannot be read — fail closed, treat as not-unpackable).
    """
    try:
        data = file_path.read_bytes()
    except OSError:
        # Unreadable -> not something we can or should unpack. Fail closed.
        return False
    return UPX_MAGIC in data and UPX_BANNER in data


def _build_unpack_argv(
    upx_path: str, host_sample_path: Path, host_out_dir: Path
) -> list[str]:
    """Build the bubblewrap command line that runs ``upx -d`` confined.

    The box has no network (``--unshare-all`` severs it and nothing re-shares),
    a read-only system view just large enough to run upx, the sample bound
    read-only at a fixed in-box path and one writable output dir. No
    capabilities, dies with the parent. The sample path appears only as a bind
    *source*; upx is handed the fixed in-box path, never a sample-derived string
    as a command argument.

    Args:
        upx_path (str): Absolute path to the host ``upx`` binary (also valid
            inside the box because ``/usr`` is bound read-only).
        host_sample_path (Path): The packed sample on the host, bound read-only
            at ``_BOX_SAMPLE_PATH`` inside the box.
        host_out_dir (Path): Host directory bound read-write at ``/out`` so the
            unpacked file is readable after the box exits.

    Returns:
        list[str]: The full ``bwrap … upx -d …`` command line.
    """
    return [
        "bwrap",
        "--unshare-all",  # no net, no IPC, its own pid/mount/user namespaces
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        # Read-only system view: enough to load and run upx, nothing writable.
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        # The hostile input, read-only, mapped to a fixed in-box path.
        "--ro-bind",
        str(host_sample_path),
        _BOX_SAMPLE_PATH,
        # The one writable location: the output directory.
        "--bind",
        str(host_out_dir),
        _BOX_OUT_DIR,
        "--cap-drop",
        "ALL",
        "--",
        upx_path,
        "-d",
        "-o",
        f"{_BOX_OUT_DIR}/{_BOX_OUT_NAME}",
        _BOX_SAMPLE_PATH,
    ]


def unpack(file_path: Path, work_dir: Path) -> UnpackResult:
    """Unpack a UPX-packed sample inside a throwaway box, fail closed on anything.

    Steps: confirm the file is UPX-packed, confirm ``upx`` and ``bwrap`` exist,
    then run ``upx -d`` confined, writing the payload into ``work_dir``. Every
    failure mode (not packed, tools missing, upx refuses, timeout, oversize
    output, any exception) returns a result whose ``unpacked_path`` is ``None``
    so the caller analyses the packed bytes and never infers "clean".

    Args:
        file_path (Path): The packed sample to unpack.
        work_dir (Path): A caller-owned directory to place the unpacked payload
            in and to bind as the box's writable output dir. Must already exist.

    Returns:
        UnpackResult: The outcome. ``unpacked_path`` is set only on success.

    Raises:
        Nothing: all errors are caught and reported as a fail-closed result.
    """
    try:
        packed_size = file_path.stat().st_size
    except OSError:
        return UnpackResult(packer=None, unpacked_path=None, reason="error")

    if not is_upx_packed(file_path):
        return UnpackResult(
            packer=None,
            unpacked_path=None,
            reason="not-packed",
            packed_size=packed_size,
        )

    upx_path = shutil.which("upx")
    if upx_path is None:
        # No unpacker on this host -> analyse the packed bytes (fail closed).
        return UnpackResult(
            packer="upx",
            unpacked_path=None,
            reason="upx-unavailable",
            packed_size=packed_size,
        )
    if shutil.which("bwrap") is None:
        # Refuse to run upx on hostile bytes without the box (CLAUDE.md §1/§8).
        return UnpackResult(
            packer="upx",
            unpacked_path=None,
            reason="bwrap-unavailable",
            packed_size=packed_size,
        )

    out_path = work_dir / _BOX_OUT_NAME
    argv = _build_unpack_argv(upx_path, file_path, work_dir)

    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            timeout=PACKER_UNPACK_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        _discard(out_path)
        return UnpackResult(
            packer="upx",
            unpacked_path=None,
            reason="timeout",
            packed_size=packed_size,
        )
    except OSError:
        return UnpackResult(
            packer="upx",
            unpacked_path=None,
            reason="error",
            packed_size=packed_size,
        )

    # upx returns non-zero when it refuses a file (e.g. a tampered/forged header,
    # which malware uses to defeat `upx -d`). Treat that as a fail-closed miss.
    if completed.returncode != 0 or not out_path.exists():
        _discard(out_path)
        return UnpackResult(
            packer="upx",
            unpacked_path=None,
            reason="upx-refused",
            packed_size=packed_size,
        )

    unpacked_size = out_path.stat().st_size
    # Decompression-bomb guard: a tiny packed file must not yield a huge payload.
    if unpacked_size > PACKER_MAX_UNPACK_BYTES:
        _discard(out_path)
        return UnpackResult(
            packer="upx",
            unpacked_path=None,
            reason="oversize",
            packed_size=packed_size,
            unpacked_size=unpacked_size,
        )

    return UnpackResult(
        packer="upx",
        unpacked_path=out_path,
        reason="ok",
        packed_size=packed_size,
        unpacked_size=unpacked_size,
    )


def _discard(path: Path) -> None:
    """Delete a partial/oversize unpack output, ignoring errors.

    Args:
        path (Path): The output file to remove if present.

    Returns:
        None
    """
    try:
        path.unlink(missing_ok=True)
    except OSError:
        # Best effort: the caller never trusts a failed unpack anyway.
        pass
