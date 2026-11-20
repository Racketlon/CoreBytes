"""
Tests for ELF Analyzer
We test the ELFAnalyzer by parsing real ELF binaries from the
system and verifying section parsing, imports, and entropy.
"""

import tempfile
from pathlib import Path

from corebytes.analysis.static.elf_analyzer import ELFAnalyzer


class TestELFAnalyzer:
    """
    Tests for the ELFAnalyzer class.
    """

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
