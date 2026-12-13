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


class TestYaraLoaderHardening:
    """
    The loader discovers rules recursively and tolerates a bad rule file so a
    large vendored pack cannot disable the whole scanner (CLAUDE.md §2.8).
    """

    def test_discovers_rules_recursively(self):
        """
        Vendored packs under yara/vendor/<source>/ are discovered, not just the
        top-level rules; namespaces are the relative path, so same-named files
        in different packs do not collide.
        """
        analyzer = YaraAnalyzer()
        rules = analyzer.list_rules()
        assert "shikata_ga_nai" in rules  # top-level rule still found
        assert any(name.startswith("vendor/") for name in rules)

    def test_one_broken_rule_is_skipped_not_fatal(self, tmp_path):
        """
        A malformed rule file is skipped and recorded; the good rules still
        compile. A single bad third-party rule must never take the scanner down.
        """
        (tmp_path / "good.yar").write_text(
            'rule good_marker { strings: $a = "COREBYTES_OK" condition: $a }'
        )
        (tmp_path / "broken.yar").write_text("rule broken { this is not yara }")
        analyzer = YaraAnalyzer()
        analyzer.rules_dir = tmp_path
        analyzer._rules = None  # force a recompile against the temp pack
        sample = tmp_path / "s.bin"
        sample.write_bytes(b"...COREBYTES_OK...")
        matched = analyzer.get_matched_rules(sample)
        assert "good_marker" in matched
        assert any("broken" in p.name for p, _ in analyzer.skipped)
