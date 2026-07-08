"""
Utilities Module

Shared helper classes used across the Engine and analysis modules:

  - Hashing         — MD5/SHA256 file hashing for API lookups
  - Network         — Internet connectivity check (socket probe to 8.8.8.8:53)
  - JSONFormatter   — VirusTotal and Hybrid Analysis response parsing
"""

from .hashing import Hashing
from .json_formatter import JSONFormatter

__all__ = ["Hashing", "JSONFormatter"]
