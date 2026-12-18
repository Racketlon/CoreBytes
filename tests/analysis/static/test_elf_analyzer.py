"""
Tests for ELF Analyzer
We test the ELFAnalyzer by parsing real ELF binaries from the
system and verifying section parsing, imports, and entropy.
"""

import struct
import tempfile
from pathlib import Path

from corebytes.analysis.static.elf_analyzer import ELFAnalyzer


def _stripped_elf_bytes() -> bytes:
    """
    Build a minimal section-less ELF64: one PT_LOAD segment, no section headers.

    Returns:
        bytes: A parseable ELF whose only "section" is the LOAD-segment
            fallback (``[segment 0]``).
    """
    base = 0x400000
    code = bytes(range(32))
    ph_off, phentsize = 64, 56
    code_off = ph_off + phentsize
    total = code_off + len(code)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, total, total, 0x1000)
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
            0,
            0,
            64,
            phentsize,
            1,
            0,
            0,
            0,
        )
    )
    return ehdr + phdr + code


class TestELFAnalyzer:
    """
    Tests for the ELFAnalyzer class.
    """

    def test_parse_does_not_leak_sections_across_files(self, tmp_path):
        """
        A reused analyser must not leak a previous file's sections.

        ``parse`` fills ``self.sections`` additively, so without the per-file
        reset a reused ELFAnalyzer (the GUI, or a batch run such as the static
        benchmark) would carry one file's sections into the next. Parsing a
        sectioned binary and then a section-less one must leave only the
        section-less file's LOAD-segment entries.

        Args:
            tmp_path: Pytest temporary directory for the stripped sample.

        Returns:
            None
        """
        analyzer = ELFAnalyzer(file_path=Path("/bin/echo"))
        analyzer.parse()
        assert any(
            not name.startswith("[segment") for name in analyzer.sections
        ), "/bin/echo should expose named sections"

        stripped = tmp_path / "stripped.elf"
        stripped.write_bytes(_stripped_elf_bytes())
        analyzer.file_path = stripped
        analyzer.parse()

        # Only the stripped file's LOAD segment remains - nothing leaked from
        # the first file.
        assert list(analyzer.sections), "expected the LOAD-segment fallback"
        assert all(
            name.startswith("[segment") for name in analyzer.sections
        ), f"leaked sections from the previous file: {list(analyzer.sections)}"

    def test_parse_elf_from_real_binary(self):
        """
        A real ELF binary (/bin/echo) should parse successfully
        and expose at least a .text section.
        """
        analyzer = ELFAnalyzer(file_path=Path("/bin/echo"))
        analyzer.parse()

        sections = analyzer.get_all_sections()
        assert ".text" in sections

        text = sections[".text"]
        assert text.is_executable is True
        assert text.size > 0
        assert text.entropy > 0

    def test_extract_section(self):
        """
        We must be able to extract the raw bytes from a parsed section.
        """
        analyzer = ELFAnalyzer(file_path=Path("/bin/echo"))
        analyzer.parse()

        data = analyzer.extract_section(".text")
        assert data is not None
        assert len(data) > 0

    def test_have_imports(self):
        """
        A real ELF binary should have imported symbols (library calls).
        """
        analyzer = ELFAnalyzer(file_path=Path("/bin/echo"))
        analyzer.parse()

        assert len(analyzer.imports) > 0
        assert len(analyzer.libraries) > 0

    def test_rejects_non_elf(self):
        """
        A file that isn't a valid ELF should raise ValueError.
        """
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(b"This is not an ELF file")
            tmp_path = Path(f.name)

        try:
            analyzer = ELFAnalyzer(file_path=tmp_path)
            try:
                analyzer.parse()
                assert False, "Expected ValueError for non-ELF file"
            except ValueError:
                pass
        finally:
            tmp_path.unlink()
