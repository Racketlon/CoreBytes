"""
PE File Analyzer Module

Parses PE (Portable Executable) files and extracts section information
(including entropy analysis for identifying encoded payloads) plus the derived
facts used for triage: the import hash (imphash), the overlay offset/size,
Authenticode-signature presence, and packer hints.

Parsing dispatches to the native ``corebytes_engine`` (goblin) when it is
available; the ``pefile`` path is kept as the parity reference and the
fail-closed fallback (CLAUDE.md §3.2, invariant 8). Both produce the same
section map and derived facts on the parity corpus. imphash, overlay and
Authenticode presence are read from the engine (facts); the packer heuristic is
computed here from the sections and is a *hint* only, never a verdict on its own
(invariant 5).
"""

from dataclasses import dataclass
from pathlib import Path

import pefile

from corebytes.analysis.rust_engine import (
    RustEngineUnavailable,
    load_engine,
    run_with_engine_fallback,
)

from .entropy import Entropy

from corebytes.config.configs import (
    PACKER_EXEC_ENTROPY_THRESHOLD,
    PACKER_SECTION_NAMES,
    PE_SECTION_HIGH_ENTROPY_THRESHOLD,
)

# IMAGE_SCN_MEM_EXECUTE: the PE section characteristic bit that marks a section
# as executable. Fixed by the PE/COFF format (not a CoreBytes tunable), named
# once here (CLAUDE.md §6) for the pefile path; the native engine carries its
# own copy from the format spec.
_IMAGE_SCN_MEM_EXECUTE = 0x20000000

# Data-directory index of the Authenticode/security (certificate) table. Fixed
# by the PE/COFF format; used only to read signature *presence*.
_SECURITY_DIRECTORY_INDEX = 4


@dataclass
class SectionInfo:
    """
    Information about a PE section.

    Attributes:
        name: Section name (e.g., '.text', '.data', '.sddm')
        data: Raw bytes of the section
        size: Size of the section data in bytes
        entropy: Shannon entropy of the section data (0-8)
        virtual_address: RVA where section is loaded in memory
        raw_offset: File offset where section data begins
        is_executable: Whether section has executable permission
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


class PEFileAnalyzer:
    """
    Analyzes PE (Portable Executable) files.

    Extracts section information and calculates entropy to identify
    potentially encoded payloads (shellcode).

    Usage:
        analyzer = PEFileAnalyzer("/path/to/malware.exe")
        sections = analyzer.get_all_sections()
        high_entropy = analyzer.get_high_entropy_sections()
        shellcode = analyzer.extract_section(".sddm")

    """

    def __init__(self, file_path: Path = Path("None")) -> None:
        """
        Initialize the PE file analyzer.

        Args:
            file_path (Path): Path to the PE file

        """
        self.file_path = file_path
        self.pe: pefile.PE | None = None
        self.entropy = Entropy()
        self.sections: dict[str, SectionInfo] = {}
        # Derived facts surfaced alongside the section map (both parse paths set
        # them). imphash is pefile's import hash ("" when the file imports
        # nothing); overlay_offset/size describe appended data; has_authenticode
        # is signature *presence* only.
        self.imphash: str = ""
        self.overlay_offset: int | None = None
        self.overlay_size: int = 0
        self.has_authenticode: bool = False
        self.packer_hints: list[str] = []
        # True once parse() has run (either path). The helper methods use this to
        # lazily parse, so the native path (which leaves self.pe as None) is not
        # mistaken for "not yet parsed".
        self._parsed = False
        # Native parser (goblin) when available; the pefile path is the parity
        # reference and the fallback (fail closed, CLAUDE.md invariant 8).
        try:
            self._engine = load_engine()
        except RustEngineUnavailable:
            self._engine = None

    def parse(self) -> None:
        """
        Parse the PE file and extract section information.

        Calculates entropy for each section and determines if sections
        are executable or appear to be encoded. Dispatches to the native engine
        when available, falling back to the pefile reference otherwise; both
        produce the same section map on the parity corpus.

        Raises:
            pefile.PEFormatError: If the bytes are not a valid PE file.

        """
        raw = Path(self.file_path).read_bytes()

        # Reset per-file state. ``self.sections`` (and ``self.packer_hints``) are
        # filled additively below, so a reused analyser would otherwise leak a
        # previous file's sections into this one (see the matching reset in
        # ELFAnalyzer.parse).
        self.sections = {}
        self.packer_hints = []

        if self._engine is not None:
            # A genuine "not a PE" verdict (PEFormatError) propagates from both
            # backends; any other engine error falls back to pefile so parsing
            # still completes (CLAUDE.md invariant 9).
            run_with_engine_fallback(
                lambda: self._parse_rust(raw),
                lambda: self._parse_python(raw),
                context="parse_pe",
                reraise=(pefile.PEFormatError,),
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
        bytes) for both the native and the pefile paths, so the threshold lives
        in one place and the engine returns facts only (invariant 9).

        Args:
            name (str): Section name.
            data (bytes): Section bytes.
            virtual_address (int): RVA the section loads at.
            raw_offset (int): File offset of the section data.
            is_executable (bool): Whether the section is executable.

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
            is_encoded=entropy > PE_SECTION_HIGH_ENTROPY_THRESHOLD,
        )

    def _parse_rust(self, raw: bytes) -> None:
        """
        Populate sections via the native engine.

        Args:
            raw (bytes): The PE file bytes.

        Raises:
            pefile.PEFormatError: If the engine rejects the file. The engine
                raises ``ValueError``; it is re-raised as ``PEFormatError`` so
                callers see the same exception type as the pefile path.
        """
        try:
            facts = self._engine.parse_pe(raw)
        except ValueError as exc:
            # Keep the exception type identical to pefile.PE() so nothing that
            # catches PEFormatError changes behaviour when the engine is active.
            raise pefile.PEFormatError(str(exc)) from exc

        for section in facts["sections"]:
            self.sections[section["name"]] = self._section_from_fields(
                name=section["name"],
                data=section["data"],
                virtual_address=section["virtual_address"],
                raw_offset=section["raw_offset"],
                is_executable=section["is_executable"],
            )
        self.imphash = facts["imphash"]
        self.overlay_offset = facts["overlay_offset"]
        self.overlay_size = facts["overlay_size"]
        self.has_authenticode = facts["has_authenticode"]
        self.packer_hints = self._compute_packer_hints()
        self._parsed = True

    def _parse_python(self, raw: bytes) -> None:
        """
        Populate sections via pefile (the parity reference).

        This is what the native engine is checked against on the parity corpus;
        it must keep producing the same facts. Do not change it to call the
        engine.

        Args:
            raw (bytes): The PE file bytes.

        Raises:
            pefile.PEFormatError: If pefile cannot parse the bytes.
        """
        self.pe = pefile.PE(data=raw)

        for section in self.pe.sections:
            name = section.Name.decode("utf-8", errors="replace").strip("\x00")
            data = section.get_data()

            # Characteristics is a bitmask where each bit represents a flag.
            # IMAGE_SCN_MEM_EXECUTE marks a section as containing code that
            # should be executed, not just read/written. Malware typically
            # stores shellcode in sections marked as executable.
            is_exec = bool(section.Characteristics & _IMAGE_SCN_MEM_EXECUTE)

            self.sections[name] = self._section_from_fields(
                name=name,
                data=data,
                virtual_address=section.VirtualAddress,
                raw_offset=section.PointerToRawData,
                is_executable=is_exec,
            )

        self.imphash = self.pe.get_imphash()
        overlay_start = self.pe.get_overlay_data_start_offset()
        self.overlay_offset = overlay_start
        self.overlay_size = 0 if overlay_start is None else len(raw) - overlay_start
        # Authenticode presence only: the security data directory is non-empty.
        security = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[_SECURITY_DIRECTORY_INDEX]
        self.has_authenticode = bool(security.VirtualAddress or security.Size)
        self.packer_hints = self._compute_packer_hints()
        self._parsed = True

    def _compute_packer_hints(self) -> list[str]:
        """
        Derive packer *hints* from the parsed sections (path-independent).

        A hint is never on its own evidence of packing or maliciousness
        (invariant 5): it flags a known packer section name, or an executable
        section whose entropy is high enough to suggest compression/encryption.
        The signal set is tunable in ``configs.py``. Computed the same way for
        both parse paths, since it reads only ``self.sections``.

        Returns:
            list[str]: Sorted, de-duplicated hint strings.
        """
        hints: set[str] = set()
        for name, section in self.sections.items():
            if name.lower() in PACKER_SECTION_NAMES:
                hints.add(f"packer_section:{name}")
            if (
                section.is_executable
                and section.entropy >= PACKER_EXEC_ENTROPY_THRESHOLD
            ):
                hints.add(f"high_entropy_executable:{name}")
        return sorted(hints)

    def get_high_entropy_sections(
        self, threshold: float = PE_SECTION_HIGH_ENTROPY_THRESHOLD
    ) -> dict[str, SectionInfo]:
        """
        Get sections with entropy above threshold.

        High entropy sections (> threshold) often indicate encoded/encrypted content.

        Args:
            threshold (float): Minimum entropy value (default from configs)

        Returns:
            Dictionary mapping section names to SectionInfo objects

        """
        if not self._parsed:
            self.parse()

        return {
            name: section
            for name, section in self.sections.items()
            if section.entropy > threshold
        }

    def get_executable_sections(self) -> dict[str, SectionInfo]:
        """
        Get sections with executable permissions.

        Returns:
            Dictionary mapping section names to SectionInfo objects

        """
        if not self._parsed:
            self.parse()

        return {
            name: section
            for name, section in self.sections.items()
            if section.is_executable
        }

    def extract_section(self, section_name: str) -> bytes | None:
        """
        Extract raw bytes from a specific section.

        Args:
            section_name (str): Name of the section (e.g., '.text', '.sddm')

        Returns:
            Raw bytes of the section, or None if not found

        """
        if not self._parsed:
            self.parse()

        section = self.sections.get(section_name)
        if section:
            return section.data
        return None

    def get_all_sections(self) -> list[str]:
        """
        Get names of all sections.

        Returns:
            List of section names

        """
        if not self._parsed:
            self.parse()

        return list(self.sections.keys())

    def get_section_info(self, section_name: str) -> SectionInfo | None:
        """
        Get information about a specific section.

        Args:
            section_name (str): Name of the section

        Returns:
            SectionInfo object, or None if not found

        """
        if not self._parsed:
            self.parse()

        return self.sections.get(section_name)

    def get_imphash(self) -> str:
        """
        Get the import hash (imphash) of the PE.

        Matches pefile's ``get_imphash`` - an MD5 over the imported symbol
        names, used to cluster related samples. Empty when the file imports
        nothing. A fact for the human/report, not a verdict signal.

        Returns:
            str: The imphash hex digest, or ``""`` when there are no imports.

        """
        if not self._parsed:
            self.parse()

        return self.imphash

    def get_overlay(self) -> tuple[int, int] | None:
        """
        Get the overlay (data appended after the last section), if any.

        Returns:
            tuple[int, int] | None: ``(offset, size)`` of the overlay, or None
            when the file has no overlay.

        """
        if not self._parsed:
            self.parse()

        if self.overlay_offset is None:
            return None
        return (self.overlay_offset, self.overlay_size)

    def is_authenticode_present(self) -> bool:
        """
        Report whether an Authenticode signature is present (presence only).

        True when the security data directory is non-empty. The signature is
        *not* validated - a present signature is not a trust signal, and an
        absent one is not a malice signal; both are context for the human.

        Returns:
            bool: Whether a signature is present.

        """
        if not self._parsed:
            self.parse()

        return self.has_authenticode

    def get_packer_hints(self) -> list[str]:
        """
        Get packer hints derived from the sections.

        Hints only (invariant 5): a known packer section name, or an executable
        section with high entropy. Never on their own a verdict.

        Returns:
            list[str]: Sorted hint strings (empty when none apply).

        """
        if not self._parsed:
            self.parse()

        return list(self.packer_hints)
