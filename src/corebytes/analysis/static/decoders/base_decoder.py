"""
Base Decoder Interface

Abstract base class for all shellcode decoders.
Inherit from this class to implement new decoders.
"""

from abc import ABC, abstractmethod

from .decoder_result import DecoderResult


class BaseDecoder(ABC):
    """
    Abstract base class for all shellcode decoders.

    To add a new decoder:
        1. Create a new file in the decoders/ folder
        2. Inherit from BaseDecoder
        3. Implement detect() and decode() methods
        4. The decoder will be auto-discovered by DecoderAnalyzer
    """

    name: str = "base_decoder"

    def detect(self, shellcode: bytes) -> bool:
        """
        Check if this decoder can handle the given shellcode.

        Not all decoders implement detection (UnicornDecoder cannot
        know without actually running). Default returns True for
        any data >= 16 bytes, which is the minimum for brute-force
        math decoding.

        Args:
            shellcode (bytes): The raw shellcode bytes to analyze

        Returns:
            bool: True if this decoder matches the shellcode format
        """
        return len(shellcode) >= 16

    @abstractmethod
    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Decode the shellcode using this decoder's method.

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded_data on success, or
                error_message describing what went wrong
        """
        pass
