"""
Simple XOR Decoder

Detects and decodes simple single-byte XOR encoded shellcode.

Detection: Shannon entropy between 4.0 and 7.0 (not random enough for encryption)
Decoding: Brute-force XOR key search with ASCII validation
"""

from typing import Optional

from .base_decoder import BaseDecoder
from .decoder_result import DecoderResult
from ..entropy import Entropy


class XorSimpleDecoder(BaseDecoder):
    """
    Decoder for simple XOR encoded shellcode.

    Uses entropy analysis to detect and brute-force key search to decode.
    """

    def __init__(self):
        self.name = "xor_simple"
        self.description = "Simple XOR encoder with fixed key"
        self.entropy = Entropy()
        self.ENTROPY_MIN = 4.0
        self.ENTROPY_MAX = 7.0
        self.ASCII_THRESHOLD = 0.7
        self.MIN_SAMPLE_SIZE = 16
        self.KEY_SEARCH_SAMPLE = 32

    def detect(self, shellcode: bytes) -> bool:
        """
        Detect if shellcode is simple XOR encoded.

        Checks entropy: too high (>7.0) suggests strong encryption,
        too low (<4.0) suggests plain data.

        Args:
            shellcode (bytes): The raw shellcode bytes to analyze

        Returns:
            bool: True if entropy suggests XOR encoding
        """
        if len(shellcode) < self.MIN_SAMPLE_SIZE:
            return False

        entropy = self.entropy.calculate_shannon_entropy(shellcode)
        return self.ENTROPY_MIN < entropy < self.ENTROPY_MAX

    def _find_xor_key(self, data: bytes) -> Optional[bytes]:
        """
        Find XOR key by brute-force search.

        Tries all possible single-byte keys and returns the first
        that produces mostly ASCII output.

        The formula for XOR decoding is:

        $$
        decoded_i = encoded_i \\oplus key
        $$

        where $\\oplus$ is the XOR operation.

        Args:
            data (bytes): Sample of shellcode to analyze

        Returns:
            bytes: XOR key as single byte, or None if not found
        """
        if len(data) < 4:
            return None

        for key in range(1, 256):
            # Decode first 32 bytes with candidate key
            decoded = bytes([b ^ key for b in data[: self.KEY_SEARCH_SAMPLE]])

            # Check if result is mostly ASCII characters
            ascii_count = sum(1 for b in decoded if 32 <= b <= 126 or b == 0)
            if ascii_count / len(decoded) > self.ASCII_THRESHOLD:
                return bytes([key])

        return None

    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Decode simple XOR encoded shellcode.

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded data or error
        """
        try:
            key = self._find_xor_key(shellcode)

            if not key:
                return DecoderResult(
                    success=False,
                    decoded_data=None,
                    decoder_name=self.name,
                    metadata={},
                    error_message="Could not find XOR key",
                )

            # Apply XOR with found key to decode entire payload
            decoded = bytes([b ^ key[0] for b in shellcode])

            # Validate decode by checking ASCII ratio
            ascii_count = sum(1 for b in decoded if 32 <= b <= 126 or b == 0)
            success = ascii_count / len(decoded) > 0.5 if decoded else False

            return DecoderResult(
                success=success,
                decoded_data=decoded,
                decoder_name=self.name,
                metadata={
                    "encoder_type": "xor_simple",
                    "key": hex(key[0]),
                },
            )

        except Exception as e:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message=str(e),
            )
