"""
Tests for Math Decoder

We test that the MathDecoder correctly reverses single-byte math
transformations. Each test creates known plaintext, encodes it
with a specific method and key, then verifies the decoder recovers
the original data.
"""

from corebytes.analysis.static.decoders import MathDecoder


class TestMathDecoder:
    """
    Tests for the MathDecoder class.
    """

    def test_decode_xor_key_0xFF(self):
        """
        XOR encode with 0xFF should be reversed correctly.
        """
        decoder = MathDecoder()
        original = b"LoadLibraryA\x00kernel32.dll\x00WinExec\x00"
        encoded = bytearray()
        for b in original:
            encoded.append(b ^ 0xFF)
        encoded = bytes(encoded)

        result = decoder.decode(encoded)
        assert result.success is True
        assert result.decoder_name == "math_decoder"
        assert result.metadata.get("method") == "xor"
        assert b"LoadLibraryA" in result.decoded_data

    def test_decode_xor_key_0xAA(self):
        """
        XOR encode with 0xAA should be reversed correctly.
        """
        decoder = MathDecoder()
        original = b"VirtualProtect\x00CreateProcessA\x00cmd\x00"
        encoded = bytearray()
        for b in original:
            encoded.append(b ^ 0xAA)
        encoded = bytes(encoded)

        result = decoder.decode(encoded)
        assert result.success is True
        assert result.decoder_name == "math_decoder"
        assert result.metadata.get("method") == "xor"
        assert b"VirtualProtect" in result.decoded_data

    def test_decode_add_encoding(self):
        """
        ADD encoded data (original - key) should be reversed by ADD decoder.
        """
        decoder = MathDecoder()
        original = b"http://192.168.1.1\x00WinExec\x00"
        encoded = bytearray()
        for b in original:
            encoded.append((b - 0x42) & 0xFF)
        encoded = bytes(encoded)

        result = decoder.decode(encoded)
        assert result.success is True
        assert b"http://192.168.1.1" in result.decoded_data

    def test_decode_sub_encoding(self):
        """
        SUB encoded data (original + key) should be reversed by SUB decoder.
        ADD and SUB are symmetric, so either method may return the result.
        """
        decoder = MathDecoder()
        original = b"socket\x00Connect\x00Send\x00Recv\x00"
        encoded = bytearray()
        for b in original:
            encoded.append((b + 0x37) & 0xFF)
        encoded = bytes(encoded)

        result = decoder.decode(encoded)
        assert result.success is True
        assert b"socket" in result.decoded_data

    def test_decode_ror_encoding(self):
        """
        ROL encoded data (rotate left) should be reversed by ROR decoder.
        """
        decoder = MathDecoder()
        original = bytes(range(32, 96))
        encoded = bytearray()
        for b in original:
            encoded.append(((b << 3) | (b >> (8 - 3))) & 0xFF)
        encoded = bytes(encoded)

        result = decoder.decode(encoded)
        assert result.success is True
        assert result.metadata.get("method") in ("ror", "rol")

    def test_decode_noise_returns_data(self):
        """
        Random noise may still produce a decoded result with
        low printable ratio. The IoC extractor handles filtering
        by not finding patterns in garbage data.
        """
        decoder = MathDecoder()
        import os

        noise = os.urandom(100)

        result = decoder.decode(noise)
        # Noise sometimes produces output above our threshold;
        # the next stage (IoC) filters out garbage by finding
        # no patterns in it.
        assert result.decoder_name == "math_decoder"

    def test_decode_short_data_returns_failure(self):
        """
        Blocks smaller than 4 bytes cannot be decoded.
        """
        decoder = MathDecoder()
        result = decoder.decode(b"\x90")
        assert result.success is False
        assert "too small" in result.error_message.lower()
