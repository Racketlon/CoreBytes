"""
Base Decoder Interface

Abstract base class for all shellcode decoders.
Inherit from this class to implement new decoders.
"""

from abc import ABC, abstractmethod
from typing import List, Dict, Any

from .decoder_result import DecoderResult


class BaseDecoder(ABC):
    """
    Abstract base class for all shellcode decoders.

    To add a new decoder:
        1. Create a new file in the decoders/ folder
        2. Inherit from BaseDecoder
        3. Implement detect() and decode() methods
        4. The decoder will be auto-discovered
    """

    name: str = "base_decoder"
    description: str = "Base decoder"
    detection_patterns: List[bytes] = []

    @abstractmethod
    def detect(self, shellcode: bytes) -> bool:
        """
        Check if this decoder can handle the given shellcode.

        Args:
            shellcode (bytes): The raw shellcode bytes to analyze

        Returns:
            bool: True if this decoder matches the shellcode
        """
        pass

    @abstractmethod
    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Decode the shellcode.

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded data or error
        """
        pass

    def get_info(self) -> Dict[str, Any]:
        """
        Return decoder metadata.

        Returns:
            Dict[str, Any]: Dictionary with name, description, and detection pattern count
        """
        return {
            "name": self.name,
            "description": self.description,
            "detection_patterns": len(self.detection_patterns),
        }
