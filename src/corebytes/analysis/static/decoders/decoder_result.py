"""
Decoder Result Dataclass

Holds the result of a decoder operation including success status,
decoded data, confidence score, and optional metadata.
"""

from dataclasses import dataclass
from typing import Optional, Dict, Any


@dataclass
class DecoderResult:
    """
    Result of a decoder operation.

    Attributes:
        success: Whether decoding succeeded
        decoded_data: The decoded shellcode bytes, or None if failed
        decoder_name: Name of the decoder that processed the shellcode
        metadata: Additional information about the decoding process
        error_message: Error description if decoding failed
    """

    success: bool
    decoded_data: Optional[bytes]
    decoder_name: str
    metadata: Dict[str, Any]
    error_message: Optional[str] = None
