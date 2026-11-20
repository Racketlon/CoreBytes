"""
Tests for Format Decoder
We test decoding of text-encoded payloads: Base64, Hex, Unicode
(UTF-16-LE).
"""

from corebytes.analysis.static.decoders import FormatDecoder


class TestFormatDecoder:
    """
    Tests for the FormatDecoder decode method.
    """

    def test_decode_base64(self):
        """
        Base64 decode must recover the original binary payload.
        """
        decoder = FormatDecoder()
        data = b"dGVzdGluZyBzaGVsbGNvZGUgZGVjb2Rpbmc="
        result = decoder.decode(data)

        assert result.success is True
        assert result.decoder_name == "format_decoder"
        assert result.metadata.get("encoder_type") == "base64"
        assert result.decoded_data == b"testing shellcode decoding"

    def test_decode_hex(self):
        """
        Hex decode must recover the original bytes.
        """
        decoder = FormatDecoder()
        data = b"48656c6c6f576f726c64"
        result = decoder.decode(data)

        assert result.success is True
        assert result.metadata.get("encoder_type") == "hex"
        assert result.decoded_data == b"HelloWorld"

    def test_decode_unicode(self):
        """
        Unicode decode strips the null high-bytes to recover ASCII.
        """
        decoder = FormatDecoder()
        data = b"k\x00e\x00r\x00n\x00e\x00l\x003\x002\x00"
        result = decoder.decode(data)

        assert result.success is True
        assert result.metadata.get("encoder_type") == "unicode"
        assert result.decoded_data == b"kernel32"
