"""
ELF File Analyzer Module

Parses ELF (Executable and Linkable Format) files and extracts
segment information for identifying encoded payloads.

Works without pyelftools — manually parses the ELF header and
program headers using struct.unpack. This keeps the dependency
footprint small.

ELF format reference:
  https://refspecs.linuxfoundation.org/elf/elf.pdf

Limitations:
  - 32-bit (ELFCLASS32) and 64-bit (ELFCLASS64) supported
  - Little-endian (ELFDATA2LSB) only — big-endian ELF files
    (e.g., SPARC, PowerPC) will fail to parse
  - Only PT_LOAD segments are extracted (covers all executable code)
  - Section headers are not parsed (we use program headers instead)
"""

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

from corebytes.analysis.static.entropy import Entropy

# ELF magic bytes
ELF_MAGIC = b"\x7fELF"

# e_ident indices
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1  # Little-endian
ELFDATA2MSB = 2  # Big-endian

# p_type
PT_NULL = 0
PT_LOAD = 1

# p_flags
PF_X = 1  # Execute
PF_W = 2  # Write
PF_R = 4  # Read


@dataclass
class SegmentInfo:
    """
    Information about an ELF segment (program header LOAD segment).

    Mirrors SectionInfo from pefile_analyzer.py so the decoder
    pipeline treats segments the same way as PE sections.

    Attributes:
        name: Segment label (e.g., '.text', '.data', '.rodata')
        data: Raw bytes of the segment
        size: Size of the segment data in bytes
        entropy: Shannon entropy of the segment data (0-8)
        virtual_address: Virtual address where segment is loaded
        raw_offset: File offset where segment data begins
        is_executable: Whether segment has execute permission
        is_encoded: Whether segment appears to be encoded (entropy > 5.0)
    """

    name: str
    data: bytes
    size: int
    entropy: float
    virtual_address: int
    raw_offset: int
    is_executable: bool
    is_encoded: bool = False


class ELFAnalyzer:
    """
    Analyzes ELF executable files.

    Usage:
        analyzer = ELFAnalyzer("/path/to/binary.elf")
        analyzer.parse()
        segments = analyzer.get_executable_segments()
        shellcode = analyzer.extract_segment(".text")
    """

    def __init__(self, file_path: Path):
        self.file_path = file_path
        self.entropy = Entropy()
        self.sections: Dict[str, SegmentInfo] = {}
        self._is_64bit: Optional[bool] = None
        self._entry_point: int = 0

    def parse(self) -> None:
        raw = self.file_path.read_bytes()

        if len(raw) < 16 or raw[:4] != ELF_MAGIC:
            raise ValueError("Not a valid ELF file")

        # Determine 32-bit or 64-bit from e_ident[4] (EI_CLASS)
        ei_class = raw[4]
        if ei_class == ELFCLASS32:
            self._is_64bit = False
        elif ei_class == ELFCLASS64:
            self._is_64bit = True
        else:
            raise ValueError(f"Unsupported ELF class: {ei_class}")

        # Determine endianness from e_ident[5] (EI_DATA)
        ei_data = raw[5]
        if ei_data != ELFDATA2LSB:
            raise ValueError("Big-endian ELF not supported")

        endian = "<"  # Little-endian

        # Read e_entry — used later to skip ELF headers in segment data
        if self._is_64bit:
            # e_entry: offset 24, 8 bytes
            self._entry_point = struct.unpack_from(endian + "Q", raw, 24)[0]
        else:
            # e_entry: offset 24, 4 bytes
            self._entry_point = struct.unpack_from(endian + "I", raw, 24)[0]

        if self._is_64bit:
            # 64-bit ELF header fields:
            # e_phoff: offset 32, 8 bytes
            # e_phnum: offset 56, 2 bytes
            e_phoff = struct.unpack_from(endian + "Q", raw, 32)[0]
            e_phnum = struct.unpack_from(endian + "H", raw, 56)[0]
            # 64-bit program header: p_type(4) + p_flags(4) + p_offset(8)
            #   + p_vaddr(8) + p_paddr(8) + p_filesz(8) + p_memsz(8) + p_align(8)
            ph_fmt = endian + "IIQQQQQQ"
            ph_size = 56
        else:
            # 32-bit ELF header fields:
            # e_phoff: offset 28, 4 bytes
            # e_phnum: offset 44, 2 bytes
            e_phoff = struct.unpack_from(endian + "I", raw, 28)[0]
            e_phnum = struct.unpack_from(endian + "H", raw, 44)[0]
            # 32-bit program header: p_type(4) + p_offset(4) + p_vaddr(4)
            #   + p_paddr(4) + p_filesz(4) + p_memsz(4) + p_flags(4) + p_align(4)
            ph_fmt = endian + "IIIIIIII"
            ph_size = 32

        idx = 0
        for i in range(e_phnum):
            offset = e_phoff + i * ph_size
            if offset + ph_size > len(raw):
                break

            ph_data = struct.unpack_from(ph_fmt, raw, offset)

            if self._is_64bit:
                p_type = ph_data[0]
                p_flags = ph_data[1]
                p_offset = ph_data[2]
                p_vaddr = ph_data[3]
                p_filesz = ph_data[4]
            else:
                p_type = ph_data[0]
                p_offset = ph_data[1]
                p_vaddr = ph_data[2]
                p_filesz = ph_data[4]
                p_flags = ph_data[6]

            if p_type != PT_LOAD or p_filesz == 0:
                continue

            if p_offset + p_filesz > len(raw):
                p_filesz = len(raw) - p_offset
            if p_filesz <= 0:
                continue

            segment_data = raw[p_offset : p_offset + p_filesz]
            is_exec = bool(p_flags & PF_X)

            # Name the segment based on its flags
            if is_exec:
                name = f".text_{idx}" if idx > 0 else ".text"
            elif p_flags & PF_W:
                name = f".data_{idx}" if idx > 0 else ".data"
            else:
                name = f".rodata_{idx}" if idx > 0 else ".rodata"

            idx += 1

            # Trim executable segments to start at the entry point,
            # skipping the ELF header + program headers that precede
            # the actual code in the file. This lets the decoder
            # pipeline work with code bytes directly.
            if is_exec:
                code_offset = self._entry_point - p_vaddr
                if 0 < code_offset < len(segment_data):
                    segment_data = segment_data[code_offset:]

            self.sections[name] = SegmentInfo(
                name=name,
                data=segment_data,
                size=len(segment_data),
                entropy=self.entropy.calculate_shannon_entropy(segment_data),
                virtual_address=p_vaddr,
                raw_offset=p_offset,
                is_executable=is_exec,
            )

    def get_executable_sections(self) -> Dict[str, SegmentInfo]:
        return {name: seg for name, seg in self.sections.items() if seg.is_executable}

    def get_high_entropy_sections(
        self, threshold: float = 4.0
    ) -> Dict[str, SegmentInfo]:
        return {
            name: seg for name, seg in self.sections.items() if seg.entropy >= threshold
        }

    def get_all_sections(self) -> Dict[str, SegmentInfo]:
        return dict(self.sections)

    def extract_section(self, name: str) -> Optional[bytes]:
        seg = self.sections.get(name)
        return seg.data if seg else None
