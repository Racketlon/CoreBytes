"""
Decoder Result Dataclass

Holds the result of a decoder operation including success status,
decoded data and optional metadata.
"""

from dataclasses import dataclass
from typing import Any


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
    decoded_data: bytes | None
    decoder_name: str
    metadata: dict[str, Any]
    error_message: str | None = None
