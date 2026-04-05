"""
Decoders Module

Modular decoder system for shellcode analysis.
Drop new decoder files in this directory to extend detection.

Available Decoders:
    - ShikataGaNaiDecoder: Shikata Ga Nai polymorphic XOR encoder
    - XorSimpleDecoder: Simple XOR encoder with fixed key
"""

from .decoder_result import DecoderResult
from .base_decoder import BaseDecoder
from .emulation_decoder import EmulationDecoder
from .shikata_ga_nai import ShikataGaNaiDecoder
from .xor_simple import XorSimpleDecoder

__all__ = [
    "DecoderResult",
    "BaseDecoder",
    "EmulationDecoder",
    "ShikataGaNaiDecoder",
    "XorSimpleDecoder",
]
