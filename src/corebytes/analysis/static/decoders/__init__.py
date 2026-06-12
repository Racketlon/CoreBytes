"""
Decoders Module

Modular decoder system for shellcode analysis.
Drop new decoder files in this directory to extend detection.

Available Decoders:
    - MathDecoder: Generic math decoder (XOR, ADD, SUB, ROL/ROR)
"""

from .decoder_result import DecoderResult
from .base_decoder import BaseDecoder
from .math_decoder import MathDecoder

__all__ = [
    "DecoderResult",
    "BaseDecoder",
    "MathDecoder",
]
