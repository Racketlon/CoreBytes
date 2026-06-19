"""
Decoders Module

Modular decoder system for shellcode analysis.
Drop new decoder files in this directory to extend detection.

Available Decoders:
    - MathDecoder: Generic math decoder (XOR, ADD, SUB, ROL/ROR)
    - FormatDecoder: Decodes Base64, Hex, Unicode text encodings
    - UnicornDecoder: CPU emulation-based decoder
"""

from .decoder_result import DecoderResult
from .base_decoder import BaseDecoder
from .math_decoder import MathDecoder
from .format_decoder import FormatDecoder
from .unicorn_decoder import UnicornDecoder

__all__ = [
    "DecoderResult",
    "BaseDecoder",
    "MathDecoder",
    "FormatDecoder",
    "UnicornDecoder",
]
