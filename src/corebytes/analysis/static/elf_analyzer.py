"""
ELF File Analyzer Module

Parses ELF (Executable and Linkable Format) files and extracts
section information, imports, and entropy for identifying
encoded payloads and suspicious API calls.

Uses LIEF for all ELF parsing — supports 32/64-bit,
little/big-endian, and all standard ELF structures.
"""

from dataclasses import dataclass
from pathlib import Path

import lief

from corebytes.analysis.rust_engine import (
    RustEngineUnavailable,
    load_engine,
    run_with_engine_fallback,
)

from .entropy import Entropy

# Section entropy at or above this is flagged as potentially encoded. Defined
# once here (CLAUDE.md §6) and used by both the native and the LIEF paths.
_HIGH_ENTROPY_THRESHOLD = 5.0


@dataclass
class SectionInfo:
    """
    Information about an ELF section.

    Attributes:
        name: Section name (e.g., '.text', '.data', '.rodata')
        data: Raw bytes of the section
        size: Size of the section data in bytes
        entropy: Shannon entropy of the section data (0-8)
        virtual_address: Virtual address where section is loaded
        raw_offset: File offset where section data begins
        is_executable: Whether section has execute permission
        is_encoded: Whether section appears to be encoded (entropy > 5.0)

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
    Analyzes ELF executable files using LIEF.

    Extracts section information with entropy analysis, imported
    API calls, and linked libraries for shellcode detection.

    """

    def __init__(self, file_path: Path = "None") -> None:
        """
        Initialise the ELF analyzer.

        Args:
            file_path (Path): Path to the ELF binary to analyze.

        """
        self.file_path = file_path
        self.entropy = Entropy()
        self.sections: dict[str, SectionInfo] = {}
        self.imports: list[str] = []
        self.libraries: list[str] = []
        # Native parser (goblin) when available; the LIEF path is the parity
        # reference and the fallback (fail closed, CLAUDE.md invariant 8).
        try:
            self._engine = load_engine()
        except RustEngineUnavailable:
            self._engine = None

    def parse(self) -> None:
        """
        Parse the ELF file and extract section information.

        Extracts sections (permissions, addresses, entropy), dynamic symbols
        (imported API calls) and linked libraries (NEEDED entries). Dispatches
        to the native engine when available, falling back to the LIEF reference
        otherwise; both produce the same sections/imports/libraries on the
        parity corpus.

        Why sections and not program headers? Sections map 1:1 to PE sections,
        which the decoder pipeline already handles. Stripped binaries with no
        sections fall back to LOAD segments.

        Raises:
            ValueError: If the file is not a valid (little-endian) ELF.

        """
        raw = self.file_path.read_bytes()

        # Reset per-file state. ``self.sections`` is filled additively by the
        # parse paths below, so a reused analyser (the GUI, or a batch run over
        # several files) would otherwise leak a previous file's sections into
        # this one. imports/libraries are reassigned below, but clearing them
        # here also means a parse that raises leaves no stale data behind.
        self.sections = {}
        self.imports = []
        self.libraries = []

        if len(raw) < 4 or raw[:4] != b"\x7fELF":
            raise ValueError("Not a valid ELF file")

        if self._engine is not None:
            # A genuine "not a valid ELF" verdict (ValueError) propagates from
            # both backends; any other engine error falls back to LIEF so parsing
            # still completes (CLAUDE.md invariant 9).
            run_with_engine_fallback(
                lambda: self._parse_rust(raw),
                lambda: self._parse_python(raw),
                context="parse_elf",
                reraise=(ValueError,),
            )
        else:
            self._parse_python(raw)

    def _section_from_fields(
        self,
        name: str,
        data: bytes,
        virtual_address: int,
        raw_offset: int,
        is_executable: bool,
    ) -> SectionInfo:
        """
        Build a ``SectionInfo``, deriving entropy and the encoded flag.

        Entropy and ``is_encoded`` are computed in Python (from the section
        bytes) for both the native and the LIEF paths, so the threshold lives in
        one place and the engine returns facts only (invariant 9).

        Args:
            name (str): Section (or ``[segment N]``) name.
            data (bytes): Section/segment bytes.
            virtual_address (int): Load address.
            raw_offset (int): File offset.
            is_executable (bool): Whether it is executable.

        Returns:
            SectionInfo: The populated section record.
        """
        entropy = self.entropy.calculate_shannon_entropy(data)
        return SectionInfo(
            name=name,
            data=data,
            size=len(data),
            entropy=entropy,
            virtual_address=virtual_address,
            raw_offset=raw_offset,
            is_executable=is_executable,
            is_encoded=entropy > _HIGH_ENTROPY_THRESHOLD,
        )

    def _parse_rust(self, raw: bytes) -> None:
        """
        Populate sections/imports/libraries via the native engine.

        Args:
            raw (bytes): The ELF file bytes.

        Raises:
            ValueError: If the engine rejects the file (invalid or big-endian).
        """
        facts = self._engine.parse_elf(raw)
        self.imports = list(facts["imports"])
        self.libraries = list(facts["libraries"])
        # Sections when present; otherwise the LOAD-segment fallback - exactly
        # the choice the LIEF path makes (segments only when no sections).
        chosen = facts["sections"] or facts["load_segments"]
        for section in chosen:
            self.sections[section["name"]] = self._section_from_fields(
                name=section["name"],
                data=section["data"],
                virtual_address=section["virtual_address"],
                raw_offset=section["raw_offset"],
                is_executable=section["is_executable"],
            )

    def _parse_python(self, raw: bytes) -> None:
        """
        Populate sections/imports/libraries via LIEF (the parity reference).

        This is what the native engine is checked against on the parity corpus;
        it must keep producing the same facts. Do not change it to call the
        engine.

        Args:
            raw (bytes): The ELF file bytes.

        Raises:
            ValueError: If LIEF cannot parse the file, or it is big-endian.
        """
        elf = lief.ELF.parse(list(raw))
        if elf is None:
            raise ValueError("Not a valid ELF file")

        # Check the ELF data encoding byte (EI_DATA) at position 5 of the
        # ELF header. Little-endian stores the least significant byte first
        # (x86, most ARM). Big-endian stores the most significant byte first
        # (some ARM, Motorola, network byte order). LIEF handles both, but
        # we only support little-endian because all decoders assume it.
        if elf.header.identity_data == type(elf.header.identity_data).MSB:
            raise ValueError("Big-endian ELF not supported")

        # Extract imported function names from dynamic symbols.
        # sym.name can be str or bytes — decode bytes safely to
        # avoid crashes when LIEF returns undecoded symbol names.
        for sym in elf.dynamic_symbols:
            if not sym.name:
                continue
            if isinstance(sym.name, str):
                self.imports.append(sym.name)
            else:
                self.imports.append(sym.name.decode("utf-8", errors="replace"))

        # Linked shared libraries from DT_NEEDED entries.
        # Library names can be str or bytes — decode safely.
        self.libraries = [
            lib if isinstance(lib, str) else lib.decode("utf-8", errors="replace")
            for lib in elf.libraries
        ]

        # Parse every section: data, entropy, permissions.
        # We use sections (not segments) because they map 1:1 to
        # PE sections, keeping the decoder pipeline uniform.
        exec_flag = lief.ELF.Section.FLAGS.EXECINSTR.value
        for section in elf.sections:
            # Section content comes as memoryview; convert to bytes for entropy
            data = bytes(section.content)
            entropy = self.entropy.calculate_shannon_entropy(data)

            # section.name can also be bytes — decode safely for dict key
            name = (
                section.name
                if isinstance(section.name, str)
                else section.name.decode("utf-8", errors="replace")
            )

            sec = SectionInfo(
                name=name,
                data=data,
                size=len(data),
                entropy=entropy,
                virtual_address=section.virtual_address,
                raw_offset=section.offset,
                # Bitwise check: is the EXECINSTR flag set?
                is_executable=bool(section.flags & exec_flag),
                # Flag sections with entropy > 5.0 as potentially encoded
                is_encoded=entropy > _HIGH_ENTROPY_THRESHOLD,
            )
            self.sections[name] = sec

        # Stripped ELF binaries (e.g. msfvenom payloads) often have zero
        # sections — the code/data lives in program header segments only.
        # Fall back to LOAD segments when no sections exist.
        if not self.sections:
            for idx, seg in enumerate(elf.segments):
                if seg.type != lief.ELF.Segment.TYPE.LOAD:
                    continue
                data = bytes(seg.content)
                entropy = self.entropy.calculate_shannon_entropy(data)
                self.sections[f"[segment {idx}]"] = SectionInfo(
                    name=f"[segment {idx}]",
                    data=data,
                    size=len(data),
                    entropy=entropy,
                    virtual_address=seg.virtual_address,
                    raw_offset=seg.file_offset,
                    is_executable=bool(seg.flags & lief.ELF.Segment.FLAGS.X),
                    is_encoded=entropy > _HIGH_ENTROPY_THRESHOLD,
                )

    def get_executable_sections(self) -> dict[str, SectionInfo]:
        """
        Get only the sections with execute permission (e.g., .text).

        Shellcode must be executable at runtime, so candidates are
        likely in executable sections.

        Returns:
            Dict[str, SectionInfo]: Mapping of names to executable sections

        """
        return {name: sec for name, sec in self.sections.items() if sec.is_executable}

    def get_high_entropy_sections(
        self, threshold: float = 4.0
    ) -> dict[str, SectionInfo]:
        """
        Get sections with entropy above threshold.

        High entropy sections (>4.0) often indicate encoded/encrypted content.
        Packed shellcode typically has entropy > 6.0. A threshold of 4.0 catches
        lightly-encoded payloads while excluding plain text and clean code.

        Args:
            threshold (float): Minimum entropy value (default 4.0)

        Returns:
            Mapping of section names to SectionInfo objects

        """
        return {
            name: sec for name, sec in self.sections.items() if sec.entropy >= threshold
        }

    def get_all_sections(self) -> dict[str, SectionInfo]:
        """
        Get every section parsed from the ELF file.

        Returns:
            Dict[str, SectionInfo]: Full mapping of section names to info

        """
        return dict(self.sections)

    def extract_section(self, name: str) -> bytes | None:
        """
        Get the raw data of a specific section by name.

        Useful for pulling shellcode candidates from known sections
        like '.text' without iterating the full dictionary.

        Args:
            name (str): Section name (e.g., '.text', '.data')

        Returns:
            Optional[bytes]: Section data, or None if the section wasn't found

        """
        sec = self.sections.get(name)
        return sec.data if sec else None
