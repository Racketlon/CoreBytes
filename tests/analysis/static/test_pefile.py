"""
Tests for PE File Analyzer Module
"""

from corebytes.analysis.static.pefile_analyzer import PEFileAnalyzer

MALWARE = "/tmp/test_3.exe"


class TestPEFileAnalyzer:
    """
    Tests for PEFileAnalyzer class.
    """

    def test_parse_pe_file(self):
        """
        Test parsing a PE file.
        Verifies that the analyzer can parse a valid PE file
        and extract section information.
        """
        analyzer = PEFileAnalyzer(MALWARE)
        analyzer.parse()

        sections = analyzer.get_all_sections()
        assert len(sections) > 0
        assert ".sddm" in sections

    def test_extract_section(self):
        """
        Test extracting a specific section.
        Verifies that section data can be retrieved by name.
        """
        analyzer = PEFileAnalyzer(MALWARE)
        section_data = analyzer.extract_section(".sddm")

        assert section_data is not None
        assert len(section_data) > 0

    def test_high_entropy_sections(self):
        """
        Test identifying high entropy sections.
        Verifies that sections with high entropy are detected.
        """
        analyzer = PEFileAnalyzer(MALWARE)
        analyzer.parse()

        high_entropy = analyzer.get_high_entropy_sections(threshold=4.0)
        assert ".sddm" in high_entropy

    def test_section_info(self):
        """
        Test getting section information.
        Verifies that detailed section info is available.
        """
        analyzer = PEFileAnalyzer(MALWARE)
        info = analyzer.get_section_info(".sddm")

        assert info is not None
        assert info.name == ".sddm"
        assert info.size > 0
        assert info.entropy > 0
