"""
Core Engine Module

Central orchestrator that coordinates all analysis stages:

  - OS compatibility check
  - VirusTotal OSINT lookup
  - Static analysis (PE/ELF parsing, entropy, YARA, decoders, IoCs)
  - Dynamic analysis (Hybrid Analysis sandbox)
  - AI-powered threat assessment reporting
"""

from .engine import Engine

__all__ = ["Engine"]
