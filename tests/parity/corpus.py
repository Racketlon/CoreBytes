"""
Parity / benchmark corpus.

A small, deterministic set of **synthetic and benign** byte blobs (and the
files built from them) that both the parity harness (``tests/parity/``) and the
benchmark harness (``benchmarks/``) run analysers over. Nothing here is real
malware or a captured sample - the lab rules (CLAUDE.md §8) forbid committing
those; the "suspicious" shapes below are hand-made so a signal fires without a
weapon in the repo.

The blobs are generated from fixed seeds so Python and the Rust port see byte
for byte the same input, and so a benchmark is comparable run to run.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

# A benign text with IoC-looking tokens, so the IoC extractor has something to
# find without any malicious payload. These are documentation/example values
# (RFC 5737 / RFC 2606 reserved ranges), not live infrastructure.
_BENIGN_TEXT = (
    "CoreBytes parity sample.\n"
    "Visit https://example.com/path?q=1 for docs.\n"
    "Reach the mirror at http://test.example.org and 192.0.2.10.\n"
    "Contact noreply@example.com. Hash: d41d8cd98f00b204e9800998ecf8427e\n"
).encode("ascii")


def _prng_bytes(n: int, seed: bytes = b"corebytes-parity") -> bytes:
    """
    Produce ``n`` deterministic pseudo-random bytes.

    A SHA-256 counter stream is used instead of ``random`` so the output is
    identical across Python versions, OSes and the Rust port - parity depends
    on the two engines seeing the exact same bytes.

    Args:
        n (int): How many bytes to return.
        seed (bytes): Domain-separation seed for the stream.

    Returns:
        bytes: Exactly ``n`` high-entropy, reproducible bytes.
    """
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(seed + counter.to_bytes(8, "little")).digest()
        counter += 1
    return bytes(out[:n])


def _minimal_elf() -> bytes:
    """
    Build a minimal 64-bit ELF header (little-endian, x86-64, ET_EXEC).

    Enough bytes for OS detection and header parsing parity; it is not a
    runnable program, just a well-formed header padded to 128 bytes.

    Returns:
        bytes: A 128-byte buffer beginning with a valid ELF header.
    """
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # e_type = ET_EXEC
        0x3E,  # e_machine = x86-64
        1,  # e_version
        0x400000,  # e_entry
        0,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        0,
        0,
        0,
        0,
        0,
    )
    return header + b"\x00" * (128 - len(header))


def _ioc_rich() -> bytes:
    """
    Build a synthetic buffer exercising every IoC category at once.

    Hand-made so the IoC extractor and its Rust port are compared on sockets
    (both the forward and backward two-``push`` layouts), URLs, domains, DLLs,
    API names, file paths and command invocations - without a real payload.
    Every address/name is a reserved documentation value (RFC 5737 TEST-NET,
    RFC 2606 ``.test``/``.example``), never live infrastructure.

    Returns:
        bytes: A buffer containing at least one of each IoC type.
    """
    return (
        # Forward sockaddr_in: AF_INET, port 4444, 203.0.113.5 (TEST-NET-3).
        b"\x02\x00\x11\x5c\xcb\x00\x71\x05"
        # Backward two-push: IP 198.51.100.7 (TEST-NET-2), port 8080.
        b"\x68\xc6\x33\x64\x07\x68\x02\x00\x1f\x90"
        b"\x00http://example.test/path?q=1\x00"
        b"www.mirror.test\x00"
        b"sub.domain.test\x00"
        b"KERNEL32.dll\x00ADVapi32.dll\x00"
        b"VirtualProtect\x00CreateFileW\x00execve\x00setuid\x00"
        b"C:\\Windows\\System32\\cmd.exe\x00"
        b"/usr/bin/python3\x00"
        b"cmd.exe /c calc.exe...\x00"
        b"/bin/sh -c id\x00"
        b"powershell -enc ABCD\x00"
    )


def _minimal_pe() -> bytes:
    """
    Build a minimal PE: an ``MZ`` DOS stub pointing at a ``PE\\0\\0`` signature.

    Enough for OS detection and header parsing parity; not a runnable image.

    Returns:
        bytes: A buffer starting with ``MZ`` and carrying a PE signature.
    """
    pe_offset = 0x40
    dos = b"MZ" + b"\x00" * (pe_offset - 2)
    dos = dos[:0x3C] + struct.pack("<I", pe_offset) + dos[0x40:]
    # COFF header: machine x86-64, 0 sections, the rest zeroed.
    coff = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0, 0)
    return dos + b"PE\x00\x00" + coff + b"\x00" * 64


def byte_samples() -> dict[str, bytes]:
    """
    Return the named byte blobs the harnesses analyse.

    The set spans the entropy range (constant → uniform) plus text and
    structured-header shapes, so an analyser and its Rust port are compared on
    varied, representative input.

    Returns:
        dict[str, bytes]: Stable names mapped to their byte contents.
    """
    return {
        "empty": b"",
        "zeros_4k": b"\x00" * 4096,
        "single_byte_2k": b"\xff" * 2048,
        "repeated_abcd": b"ABCD" * 1024,
        "benign_text": _BENIGN_TEXT,
        "all_256_bytes": bytes(range(256)) * 16,
        "high_entropy_4k": _prng_bytes(4096),
        "high_entropy_64k": _prng_bytes(65536, seed=b"corebytes-parity-64k"),
        "elf_header": _minimal_elf(),
        "pe_header": _minimal_pe(),
        "ioc_rich": _ioc_rich(),
    }


def build_files(target_dir: Path) -> dict[str, Path]:
    """
    Write every byte blob to a file under ``target_dir``.

    For analysers that take a path rather than bytes (and for benchmarks that
    include file I/O). The directory is created if missing.

    Args:
        target_dir (Path): Directory to write the corpus files into.

    Returns:
        dict[str, Path]: Sample name mapped to the file written for it.
    """
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    for name, data in byte_samples().items():
        path = target_dir / f"{name}.bin"
        path.write_bytes(data)
        paths[name] = path
    return paths
