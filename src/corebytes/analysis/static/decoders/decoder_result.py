"""
Decoder Result Dataclass

Holds the result of a decoder operation including success status,
decoded data and optional metadata.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class DecoderResult:
    """
    Result of a decoder operation.

    Attributes:
        success: Whether decoding succeeded.
        decoded_data: The decoded shellcode bytes, or None if failed.
        decoder_name: Name of the decoder that processed the shellcode.
        metadata: Additional information about the decoding process
            (e.g. method name and key for MathDecoder).
        error_message: Error description if decoding failed.
    """

    success: bool
    decoded_data: Optional[bytes]
    decoder_name: str
    metadata: Dict[str, Any]
    error_message: Optional[str] = None
