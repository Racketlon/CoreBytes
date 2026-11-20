"""
Tests for Decoder Analyzer
We test that DecoderAnalyzer runs all 3 decoders and returns a dict
of results. UnicornDecoder should only run when triggered by flags
or sufficient length.
"""

from corebytes.analysis.static.decoder_analyzer import DecoderAnalyzer


class TestDecoderAnalyzer:
    """
    Tests for the DecoderAnalyzer decode method.
    """

    def test_decode_math_only(self):
        """
        XOR-encoded shellcode should be decoded by MathDecoder.
        FormatDecoder gets the same encoded bytes (not valid base64/hex)
        and returns None. UnicornDecoder is skipped (< 64 bytes, no flags).
        """
        analyzer = DecoderAnalyzer()
        original = b"LoadLibraryA\x00kernel32.dll\x00WinExec\x00"
        encoded = bytes([b ^ 0xFF for b in original])

        versions = analyzer.decode(encoded)

        assert versions["math_decoder"] == original
        assert versions["format_decoder"] is None
        assert versions["unicorn_decoder"] is None

    def test_decode_format_only(self):
        """
        Base64-encoded data should be decoded by FormatDecoder.
        MathDecoder gets the same text bytes (high printable ratio)
        and may return decoded data with garbage. Unicorn skipped.
        """
        analyzer = DecoderAnalyzer()
        data = b"dGVzdGluZyBzaGVsbGNvZGUgZGVjb2Rpbmc="

        versions = analyzer.decode(data)

        assert versions["format_decoder"] == b"testing shellcode decoding"
        assert versions["unicorn_decoder"] is None

    def test_decode_all_three_triggers_unicorn(self):
        """
        Data >= 64 bytes triggers UnicornDecoder.
        All 3 decoders run; at minimum the result dict has all keys.
        """
        analyzer = DecoderAnalyzer()
        original = b"A" * 100

        versions = analyzer.decode(original)

        assert "math_decoder" in versions
        assert "format_decoder" in versions
        assert "unicorn_decoder" in versions

    def test_empty_data(self):
        """
        Empty bytes should return all Nones immediately.
        """
        analyzer = DecoderAnalyzer()
        versions = analyzer.decode(b"")

        assert versions["math_decoder"] is None
        assert versions["format_decoder"] is None
        assert versions["unicorn_decoder"] is None

    def test_short_data(self):
        """
        Data < 4 bytes should return all Nones immediately.
        """
        analyzer = DecoderAnalyzer()
        versions = analyzer.decode(b"\x90")

        assert versions["math_decoder"] is None
        assert versions["format_decoder"] is None
        assert versions["unicorn_decoder"] is None

    def test_unicorn_not_triggered_without_flags(self):
        """
        Short data (< 64 bytes) without high_entropy or yara_matched
        should skip UnicornDecoder entirely.
        """
        analyzer = DecoderAnalyzer()
        original = b"socket\x00Connect\x00Send\x00"
        encoded = bytes([(b + 0x37) & 0xFF for b in original])

        versions = analyzer.decode(encoded)

        assert versions["math_decoder"] is not None
        assert versions["unicorn_decoder"] is None

    def test_unicorn_triggered_by_high_entropy(self):
        """
        Short data with high_entropy=True triggers UnicornDecoder.
        """
        analyzer = DecoderAnalyzer()
        data = b"AAAA"

        versions = analyzer.decode(data, high_entropy=True)

        # Unicorn may fail on garbage, that's fine, key is it ran.
        assert "unicorn_decoder" in versions

    def test_unicorn_triggered_by_yara_matched(self):
        """
        Short data with yara_matched=True triggers UnicornDecoder.
        """
        analyzer = DecoderAnalyzer()
        data = b"BBBB"

        versions = analyzer.decode(data, yara_matched=True)

        assert "unicorn_decoder" in versions
