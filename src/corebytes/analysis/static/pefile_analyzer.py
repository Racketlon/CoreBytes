"""
PE File Analyzer Module

Parses PE (Portable Executable) files and extracts section information
including entropy analysis for identifying encoded payloads.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

import pefile

from .entropy import Entropy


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

    def __init__(self, file_path: Path = "None") -> None:
        """
        Initialize the PE file analyzer.

        Args:
            file_path (Path): Path to the PE file
        """
        self.file_path = file_path
        self.pe: Optional[pefile.PE] = None
        self.entropy = Entropy()
        self.sections: Dict[str, SectionInfo] = {}

    def parse(self) -> None:
        """
        Parse the PE file and extract section information.

        Calculates entropy for each section and determines if sections
        are executable or appear to be encoded.
        """
        self.pe = pefile.PE(self.file_path)

        for section in self.pe.sections:
            name = section.Name.decode("utf-8", errors="replace").strip("\x00")
            data = section.get_data()

            entropy = self.entropy.calculate_shannon_entropy(data)

            # Check section characteristics from PE header
            # Characteristics is a bitmask where each bit represents a flag.
            # 0x20000000 = IMAGE_SCN_MEM_EXECUTE (section is executable)
            # This flag indicates the section contains code that should be
            # executed, not just read/written. Malware typically stores
            # shellcode in sections marked as executable.
            char_flags = section.Characteristics
            is_exec = bool(char_flags & 0x20000000)

            self.sections[name] = SectionInfo(
                name=name,
                data=data,
                size=len(data),
                entropy=entropy,
                virtual_address=section.VirtualAddress,
                raw_offset=section.PointerToRawData,
                is_executable=is_exec,
                is_encoded=entropy > 5.0,
            )

    def get_high_entropy_sections(
        self, threshold: float = 5.0
    ) -> Dict[str, SectionInfo]:
        """
        Get sections with entropy above threshold.

        High entropy sections (>5.0) often indicate encoded/encrypted content.

        Args:
            threshold (float): Minimum entropy value (default 5.0)

        Returns:
            Dictionary mapping section names to SectionInfo objects
        """
        if not self.pe:
            self.parse()

        return {
            name: section
            for name, section in self.sections.items()
            if section.entropy > threshold
        }

    def get_executable_sections(self) -> Dict[str, SectionInfo]:
        """
        Get sections with executable permissions.

        Returns:
            Dictionary mapping section names to SectionInfo objects
        """
        if not self.pe:
            self.parse()

        return {
            name: section
            for name, section in self.sections.items()
            if section.is_executable
        }

    def extract_section(self, section_name: str) -> Optional[bytes]:
        """
        Extract raw bytes from a specific section.

        Args:
            section_name (str): Name of the section (e.g., '.text', '.sddm')

        Returns:
            Raw bytes of the section, or None if not found
        """
        if not self.pe:
            self.parse()

        section = self.sections.get(section_name)
        if section:
            return section.data
        return None

    def get_all_sections(self) -> List[str]:
        """
        Get names of all sections.

        Returns:
            List of section names
        """
        if not self.pe:
            self.parse()

        return list(self.sections.keys())

    def get_section_info(self, section_name: str) -> Optional[SectionInfo]:
        """
        Get information about a specific section.

        Args:
            section_name (str): Name of the section

        Returns:
            SectionInfo object, or None if not found
        """
        if not self.pe:
            self.parse()

        return self.sections.get(section_name)
