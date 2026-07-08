"""
Static Analysis Module

Exports the main static analysis components used by the Engine:

  - DecoderAnalyzer  — runs all decoders (math, format, unicorn)
  - ELFAnalyzer      — Linux ELF file parsing and entropy
  - Entropy          — Shannon entropy calculator
  - IOCExtractor     — Indicator of Compromise extraction
  - PEFileAnalyzer   — Windows PE file parsing and entropy
  - YaraAnalyzer     — YARA rule matching
"""

from .decoder_analyzer import DecoderAnalyzer
from .elf_analyzer import ELFAnalyzer
from .entropy import Entropy
from .ioc_extractor import IOCExtractor
from .pefile_analyzer import PEFileAnalyzer
from .yara_analyzer import YaraAnalyzer

__all__ = [
    "DecoderAnalyzer",
    "ELFAnalyzer",
    "Entropy",
    "IOCExtractor",
    "PEFileAnalyzer",
    "YaraAnalyzer",
]
