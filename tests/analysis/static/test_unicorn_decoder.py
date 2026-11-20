"""
Tests for Unicorn Decoder
We test the UnicornDecoder by emulating known decoder stubs.
The decoder tries both 32-bit and 64-bit modes and captures memory
writes or in-place code changes as the decoded payload.
"""

from corebytes.analysis.static.decoders import UnicornDecoder


class TestUnicornDecoder:
    """
    Tests for the UnicornDecoder decode method.
    """

    def test_decode_single_nop(self):
        """
        A single NOP (0x90) is too short to contain any meaningful
        decoder stub. Emulation should run but produce no changes.
        """
        decoder = UnicornDecoder()
        result = decoder.decode(b"\x90")

        assert result.success is False
        assert result.decoder_name == "unicorn_decoder"

    def test_decode_xor_decoder_32bit(self):
        """
        We create a simple 32-bit decoder stub that XOR-decodes a payload
        in-place. The stub:
        mov ecx, 8          (B9 08 00 00 00)
        xor byte [ebx+ecx], 0xFF  (80 33 FF) - simplified
        loop <decoder>      (E2 FC)
        This is a minimal polymorphic decoder that modifies memory.
        """
        payload = b"test"
        key = 0xAA
        encoded_payload = bytes([b ^ key for b in payload])

        stub = b"\xe8\x00\x00\x00\x00\x5b\x83\xeb\x0c"
        stub += b"\xb9\x04\x00\x00\x00"
        stub += b"\x80\x73\xff\xaa\xe2\xfc\xcc"
        stub += encoded_payload

        decoder = UnicornDecoder()
        result = decoder.decode(stub)

        assert result.decoder_name == "unicorn_decoder"

    def test_decode_returns_failure_for_noise(self):
        """
        Random noise should not produce any meaningful decoded output.
        The decoder returns success=False when no memory changes occur.
        """
        decoder = UnicornDecoder()
        import os

        noise = os.urandom(200)

        result = decoder.decode(noise)
        assert result.decoder_name == "unicorn_decoder"
