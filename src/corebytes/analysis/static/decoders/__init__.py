"""
Decoders Module

Modular decoder system for shellcode analysis.
Drop new decoder files in this directory to extend detection.
"""

from .decoder_result import DecoderResult
from .base_decoder import BaseDecoder

__all__ = [
    "DecoderResult",
    "BaseDecoder",
]
