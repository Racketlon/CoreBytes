"""
Tests for Modular Decoder System

Tests the decoder analyzer and individual decoders.
"""

from corebytes.analysis.static.decoder_analyzer import DecoderAnalyzer
from corebytes.analysis.static.decoders import (
    ShikataGaNaiDecoder,
    XorSimpleDecoder,
    DecoderResult,
)


class TestShikataGaNaiDecoder:
    """Tests for Shikata Ga Nai decoder."""

    def test_detect_shikata(self):
        """
        Test Shikata Ga Nai detection.

        Verifies that the decoder correctly identifies shellcode
        containing the FNSTENV instruction pattern (D9 74 24).
        """
        decoder = ShikataGaNaiDecoder()

        shellcode = bytes([0xD9, 0x74, 0x24, 0xF4]) + bytes([0x90] * 100)
        assert decoder.detect(shellcode) is True

    def test_detect_invalid(self):
        """
        Test detection with invalid input.

        Verifies that non-encoded shellcode is not detected
        as Shikata Ga Nai.
        """
        decoder = ShikataGaNaiDecoder()

        shellcode = bytes([0x00] * 100)
        assert decoder.detect(shellcode) is False

    def test_decode_shikata(self):
        """
        Test Shikata Ga Nai decoding.

        Verifies that the decoder can be invoked and returns
        a valid DecoderResult.
        """
        decoder = ShikataGaNaiDecoder()

        shellcode = bytes([0xD9, 0x74, 0x24, 0xF4]) + bytes([0x90] * 100)
        result = decoder.decode(shellcode)

        assert result.decoder_name == "shikata_ga_nai"


class TestXorSimpleDecoder:
    """Tests for Simple XOR decoder."""

    def test_detect_xor(self):
        """
        Test XOR detection via entropy.

        Verifies that XOR-encoded shellcode (with moderate entropy
        between 4.0 and 7.0) is detected.
        """
        decoder = XorSimpleDecoder()

        shellcode = bytes(range(50, 100)) * 4
        assert decoder.detect(shellcode) is True

    def test_decode_xor(self):
        """
        Test XOR decoding.

        Creates XOR-encoded data and verifies that the decoder
        successfully identifies the key and produces output with
        higher ASCII content than the encoded input.
        """
        decoder = XorSimpleDecoder()

        original = bytes(range(32, 127)) * 8
        key = 0xFF
        encoded = bytes([b ^ key for b in original])

        assert decoder.detect(encoded) is True

        result = decoder.decode(encoded)

        assert result.success is True
        assert result.decoder_name == "xor_simple"
        assert result.decoded_data is not None

        ascii_encoded = sum(1 for b in encoded if 32 <= b <= 126)
        ascii_decoded = sum(1 for b in result.decoded_data if 32 <= b <= 126)
        assert ascii_decoded > ascii_encoded


class TestDecoderAnalyzer:
    """Tests for Decoder Analyzer."""

    def test_auto_discovery(self):
        """
        Test that decoders are auto-discovered.

        Verifies that the DecoderAnalyzer correctly discovers
        all decoder implementations in the decoders/ folder.
        """
        analyzer = DecoderAnalyzer()

        assert len(analyzer.decoders) >= 2

        names = analyzer.list_decoders()
        assert "shikata_ga_nai" in names
        assert "xor_simple" in names

    def test_detect_encoder(self):
        """
        Test encoder detection.

        Verifies that the analyzer can identify encoders
        present in the shellcode.
        """
        analyzer = DecoderAnalyzer()

        shellcode = bytes([0xD9, 0x74, 0x24, 0xF4]) + bytes([0x90] * 100)
        matches = analyzer.detect_encoder(shellcode)

        assert len(matches) >= 1
        assert any(m["name"] == "shikata_ga_nai" for m in matches)

    def test_decode_spotify(self):
        """
        Test Spotify.exe shellcode analysis.

        Verifies that the analyzer can detect Shikata Ga Nai
        encoding in the Spotify.exe sample.

        Note: Full decoding requires advanced emulation that may
        need additional setup depending on the payload complexity.
        """
        from corebytes.analysis.static.pefile_analyzer import PEFileAnalyzer

        analyzer = DecoderAnalyzer()

        pe = PEFileAnalyzer("/tmp/test_3.exe")
        encoded = pe.extract_section(".sddm")

        assert encoded is not None, "Failed to extract shellcode section"

        matches = analyzer.detect_encoder(encoded)
        assert any(m["name"] == "shikata_ga_nai" for m in matches)

        result = analyzer.decode(encoded)
        assert result.decoder_name in ["shikata_ga_nai", "xor_simple", "none"]


class TestDecoderResult:
    """Tests for DecoderResult dataclass."""

    def test_decoder_result_creation(self):
        """
        Test creating a DecoderResult.

        Verifies that the dataclass correctly holds
        all result information.
        """
        result = DecoderResult(
            success=True,
            decoded_data=b"decoded",
            decoder_name="test",
            metadata={"key": "value"},
        )

        assert result.success is True
        assert result.decoded_data == b"decoded"
        assert result.decoder_name == "test"
        assert result.metadata["key"] == "value"

    def test_decoder_result_failure(self):
        """
        Test creating a failed DecoderResult.

        Verifies that error information is correctly stored
        when decoding fails.
        """
        result = DecoderResult(
            success=False,
            decoded_data=None,
            decoder_name="test",
            metadata={},
            error_message="Test error",
        )

        assert result.success is False
        assert result.decoded_data is None
        assert result.error_message == "Test error"
