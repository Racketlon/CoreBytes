from corebytes.analysis.static.yara_analyzer import YaraAnalyzer


class TestYaraAnalyzer:
    """
    Tests for YaraAnalyzer class.
    """

    def test_init(self):
        """
        Test YaraAnalyzer initialization.
        """
        analyzer = YaraAnalyzer()
        assert analyzer.rules is not None

    def test_list_rules(self):
        """
        Test listing available rules.
        """
        analyzer = YaraAnalyzer()
        rules = analyzer.list_rules()
        assert "shikata_ga_nai" in rules

    def test_scan_malware(self):
        """
        Test scanning malware file.
        """
        analyzer = YaraAnalyzer()
        matches = analyzer.scan("/tmp/test.exe")
        assert "shikata_ga_nai" in matches

    def test_get_matched_rules(self):
        """
        Test getting matched rule names.
        """
        analyzer = YaraAnalyzer()
        matched = analyzer.get_matched_rules("/tmp/test.exe")
        assert "shikata_ga_nai" in matched

    def test_analyze(self):
        """
        Test comprehensive analysis.
        """
        analyzer = YaraAnalyzer()
        result = analyzer.analyze("/tmp/test.exe")
        assert result["is_malicious"] is True
        assert result["threat_level"] in ["SUSPICIOUS", "HIGH"]

    def test_legitimate_file(self):
        """
        Test scanning legitimate file.
        """
        analyzer = YaraAnalyzer()
        result = analyzer.analyze("/tmp/test_2.exe")
        assert result["is_malicious"] is False
