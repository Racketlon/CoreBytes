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


def _dynamic_elf() -> bytes:
    """
    Build a complete, well-formed little-endian ELF64 with a dynamic table.

    It carries real section headers (`.text`, `.hash`, `.dynsym`, `.dynstr`,
    `.dynamic`, `.shstrtab`), a `PT_LOAD`/`PT_DYNAMIC` program-header pair, a
    SysV hash table (so a DYNAMIC-driven parser can count the symbols), two
    `DT_NEEDED` libraries and two imported symbols. Everything is synthetic -
    the names (`libc.so.6`, `libfoo.so`, `myfunc`) are placeholders, not a real
    program - so LIEF and the `goblin` port can be compared on a realistic shape
    without a binary in the repo.

    Returns:
        bytes: A parseable dynamic ELF64 executable.
    """
    base = 0x400000
    text = bytes(range(16))
    dynstr = b"\x00libc.so.6\x00libfoo.so\x00myfunc\x00otherfunc\x00"

    def soff(token: bytes) -> int:
        return dynstr.index(token)

    def sym(name: int, info: int = 0x12, shndx: int = 0) -> bytes:
        # Elf64_Sym: name(u32) info(u8) other(u8) shndx(u16) value(u64) size(u64)
        return struct.pack("<IBBHQQ", name, info, 0, shndx, 0, 0)

    dynsym = sym(0, 0, 0) + sym(soff(b"myfunc")) + sym(soff(b"otherfunc"))
    # SysV hash: nbucket, nchain(=symbol count), buckets, chains.
    hashsec = (
        struct.pack("<II", 1, 3) + struct.pack("<I", 0) + struct.pack("<III", 0, 0, 0)
    )
    shstr = b"\x00.text\x00.hash\x00.dynsym\x00.dynstr\x00.dynamic\x00.shstrtab\x00"

    def noff(token: bytes) -> int:
        return shstr.index(token)

    ph_off = 64
    phentsize, phnum = 56, 2
    text_off = ph_off + phentsize * phnum
    hash_off = text_off + len(text)
    dynsym_off = hash_off + len(hashsec)
    dynstr_off = dynsym_off + len(dynsym)
    dynamic_off = dynstr_off + len(dynstr)

    def dyn(tag: int, val: int) -> bytes:
        return struct.pack("<qQ", tag, val)

    dynamic = b"".join(
        [
            dyn(1, soff(b"libc.so.6")),  # DT_NEEDED
            dyn(1, soff(b"libfoo.so")),  # DT_NEEDED
            dyn(4, base + hash_off),  # DT_HASH
            dyn(5, base + dynstr_off),  # DT_STRTAB
            dyn(6, base + dynsym_off),  # DT_SYMTAB
            dyn(10, len(dynstr)),  # DT_STRSZ
            dyn(11, 24),  # DT_SYMENT
            dyn(0, 0),  # DT_NULL
        ]
    )
    shstr_off = dynamic_off + len(dynamic)
    shoff = shstr_off + len(shstr)

    def phdr(ptype, flags, offset, vaddr, filesz, align):
        return struct.pack(
            "<IIQQQQQQ", ptype, flags, offset, vaddr, vaddr, filesz, filesz, align
        )

    phdrs = phdr(1, 7, 0, base, shoff, 0x1000) + phdr(  # PT_LOAD RWX
        2, 6, dynamic_off, base + dynamic_off, len(dynamic), 8  # PT_DYNAMIC
    )

    def shdr(name, typ, flags, addr, offset, size, link=0, info=0, align=1, entsize=0):
        return struct.pack(
            "<IIQQQQIIQQ",
            name,
            typ,
            flags,
            addr,
            offset,
            size,
            link,
            info,
            align,
            entsize,
        )

    shdrs = b"".join(
        [
            shdr(0, 0, 0, 0, 0, 0),
            shdr(
                noff(b".text"), 1, 0x6, base + text_off, text_off, len(text), align=16
            ),
            shdr(
                noff(b".hash"),
                5,
                0x2,
                base + hash_off,
                hash_off,
                len(hashsec),
                3,
                align=8,
                entsize=4,
            ),
            shdr(
                noff(b".dynsym"),
                11,
                0x2,
                base + dynsym_off,
                dynsym_off,
                len(dynsym),
                4,
                1,
                8,
                24,
            ),
            shdr(noff(b".dynstr"), 3, 0x2, base + dynstr_off, dynstr_off, len(dynstr)),
            shdr(
                noff(b".dynamic"),
                6,
                0x3,
                base + dynamic_off,
                dynamic_off,
                len(dynamic),
                4,
                align=8,
                entsize=16,
            ),
            shdr(noff(b".shstrtab"), 3, 0, 0, shstr_off, len(shstr)),
        ]
    )
    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack(
            "<HHIQQQIHHHHHH",
            2,  # ET_EXEC
            0x3E,  # x86-64
            1,
            base + text_off,
            ph_off,
            shoff,
            0,
            64,
            phentsize,
            phnum,
            64,
            7,  # e_shnum
            6,  # e_shstrndx
        )
    )
    return ehdr + phdrs + text + hashsec + dynsym + dynstr + dynamic + shstr + shdrs


def _stripped_elf() -> bytes:
    """
    Build a stripped ELF64: program headers only, no section headers.

    Models an msfvenom-style payload where the code lives in a `PT_LOAD`
    segment and there are no sections, so the analyser must fall back to LOAD
    segments. A non-LOAD `PT_GNU_STACK` sits at index 0's neighbour to check the
    fallback skips it and numbers segments by their program-header index.

    Returns:
        bytes: A parseable, section-less ELF64 executable.
    """
    base = 0x400000
    code = bytes(range(32))
    ph_off = 64
    phentsize, phnum = 56, 2
    code_off = ph_off + phentsize * phnum
    total = code_off + len(code)

    def phdr(ptype, flags, offset, vaddr, filesz, memsz, align):
        return struct.pack(
            "<IIQQQQQQ", ptype, flags, offset, vaddr, vaddr, filesz, memsz, align
        )

    phdrs = phdr(1, 5, 0, base, total, total, 0x1000) + phdr(  # PT_LOAD R+X
        0x6474E551, 6, 0, 0, 0, 0, 0x10  # PT_GNU_STACK (index 1, not LOAD)
    )
    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack(
            "<HHIQQQIHHHHHH",
            2,
            0x3E,
            1,
            base + code_off,
            ph_off,
            0,  # e_shoff = 0 (no sections)
            0,
            64,
            phentsize,
            phnum,
            0,
            0,
            0,
        )
    )
    return ehdr + phdrs + code


def _pe_image(sections: list[tuple[bytes, int, int, int, int]], body: bytes) -> bytes:
    """
    Assemble a PE32+ image from section-header specs and a data body.

    Builds an ``MZ`` DOS stub, a ``PE\\0\\0`` signature, a PE32+ optional header
    (FileAlignment 0x200, SectionAlignment 0x1000) and the given section table,
    then appends ``body`` after a 0x200-byte header region. Everything is
    synthetic (not a runnable program), so pefile and the ``goblin`` port can be
    compared without a binary in the repo.

    Args:
        sections (list[tuple[bytes, int, int, int, int]]): One
            ``(name, rva, raw_pointer, raw_size, characteristics)`` per section.
        body (bytes): The bytes placed after the 0x200 header region (the section
            data, laid out by the ``raw_pointer`` values).

    Returns:
        bytes: The assembled PE32+ image.
    """
    e_lfanew = 0x80
    count = len(sections)
    # COFF header: x86-64, N sections, 0xF0-byte optional header, EXE | large-aware.
    coff = struct.pack("<HHIIIHH", 0x8664, count, 0, 0, 0, 0xF0, 0x22)
    # PE32+ standard fields (24 bytes): magic 0x20b, entry/base at RVA 0x1000.
    opt_std = struct.pack("<HBBIIIII", 0x20B, 1, 0, 0x200, 0x400, 0, 0x1000, 0x1000)
    # PE32+ windows-specific fields (88 bytes).
    opt_win = struct.pack(
        "<QIIHHHHHHIIIIHHQQQQII",
        0x140000000,  # ImageBase
        0x1000,  # SectionAlignment
        0x200,  # FileAlignment
        6,
        0,  # OS version
        0,
        0,  # Image version
        6,
        0,  # Subsystem version
        0,  # Win32VersionValue
        0x8000,  # SizeOfImage
        0x200,  # SizeOfHeaders
        0,  # CheckSum
        3,  # Subsystem (CUI)
        0,  # DllCharacteristics
        0x100000,
        0x1000,  # stack reserve/commit
        0x100000,
        0x1000,  # heap reserve/commit
        0,  # LoaderFlags
        16,  # NumberOfRvaAndSizes
    )
    datadirs = b"\x00" * (16 * 8)
    opt = opt_std + opt_win + datadirs

    table = b""
    for name, rva, raw_pointer, raw_size, chars in sections:
        # Name, VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData,
        # relocation/line-number pointers and counts (unused), Characteristics.
        table += struct.pack(
            "<8sIIIIIIHHI", name, 0x200, rva, raw_size, raw_pointer, 0, 0, 0, 0, chars
        )

    dos = b"MZ" + b"\x00" * (0x3C - 2) + struct.pack("<I", e_lfanew)
    dos = dos + b"\x00" * (e_lfanew - len(dos))
    headers = dos + b"PE\x00\x00" + coff + opt + table
    # Pad the headers out to SizeOfHeaders (0x200), where section data begins.
    headers = headers + b"\x00" * (0x200 - len(headers))
    return headers + body


def _pe_no_sections() -> bytes:
    """
    Build a valid PE32+ image with a well-formed optional header and 0 sections.

    The empty-section-map case (pefile and goblin both parse it to no sections).

    Returns:
        bytes: A parseable PE32+ image with no sections.
    """
    return _pe_image([], b"")


def _pe_sections() -> bytes:
    """
    Build a well-formed PE32+ image with three sections.

    Three sections - ``.text`` (code, executable), ``.rdata`` (read-only data)
    and ``.data`` (read-write) - each 0x200 bytes of raw data at a 0x200-aligned
    file offset, with distinct contents so ``get_data`` is verifiable.

    Returns:
        bytes: A parseable PE32+ image carrying three sections.
    """
    # Distinct section bodies, so the section bytes (and entropy) are verifiable.
    text_data = bytes(range(16)) + b"\x90" * (0x200 - 16)
    rdata_data = b"hello rdata\x00" + b"\x00" * (0x200 - 12)
    data_data = b"DATA" * (0x200 // 4)
    sections = [
        (b".text", 0x1000, 0x200, 0x200, 0x60000020),  # CODE | EXECUTE | READ
        (b".rdata", 0x2000, 0x400, 0x200, 0x40000040),  # INIT_DATA | READ
        (b".data", 0x3000, 0x600, 0x200, 0xC0000040),  # READ | WRITE
    ]
    return _pe_image(sections, text_data + rdata_data + data_data)


def _pe_clamped_section() -> bytes:
    """
    Build a PE32+ image whose last section's raw data runs past the file end.

    ``.data`` declares SizeOfRawData 0x400 but only 0x200 bytes are present, so a
    correct reader clamps the section content to what exists. Exercises the
    port's clamp against pefile's slice-clamp.

    Returns:
        bytes: A parseable PE32+ image with an over-long final section.
    """
    text_data = bytes(range(16)) + b"\x90" * (0x200 - 16)
    data_data = b"DATA" * (0x200 // 4)  # only 0x200 bytes, though 0x400 declared
    sections = [
        (b".text", 0x1000, 0x200, 0x200, 0x60000020),
        (b".data", 0x2000, 0x400, 0x400, 0xC0000040),  # SizeOfRawData past EOF
    ]
    return _pe_image(sections, text_data + data_data)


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
        "elf_dynamic": _dynamic_elf(),
        "elf_stripped": _stripped_elf(),
        "pe_no_sections": _pe_no_sections(),
        "pe_sections": _pe_sections(),
        "pe_clamped_section": _pe_clamped_section(),
    }


def elf_samples() -> dict[str, bytes]:
    """
    Return the corpus blobs that are parseable ELF files.

    The ELF parity harness runs over only these (feeding a non-ELF blob to the
    parser is a different test - it should raise on both paths). ``elf_header``
    is a header with no sections or segments (an empty-result case);
    ``elf_dynamic`` exercises sections/symbols/libraries; ``elf_stripped``
    exercises the LOAD-segment fallback.

    Returns:
        dict[str, bytes]: ELF sample names mapped to their bytes.
    """
    samples = byte_samples()
    return {
        name: samples[name] for name in ("elf_header", "elf_dynamic", "elf_stripped")
    }


def pe_samples() -> dict[str, bytes]:
    """
    Return the corpus blobs that are parseable PE files.

    The PE parity harness runs over only these. ``pe_no_sections`` is a valid
    image with an empty section map; ``pe_sections`` exercises the section map
    (names, RVAs, raw offsets, executable flag and section bytes);
    ``pe_clamped_section`` exercises a final section whose raw data runs past the
    file end (the content must clamp). ``pe_header`` is excluded: it has no
    optional header, which pefile rejects (its error-path parity lives in the
    PE parity test's rejection case).

    Returns:
        dict[str, bytes]: PE sample names mapped to their bytes.
    """
    samples = byte_samples()
    return {
        name: samples[name]
        for name in ("pe_no_sections", "pe_sections", "pe_clamped_section")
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
