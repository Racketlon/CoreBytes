"""
OSINT Module

Open-source intelligence gathering for malware analysis. Currently
provides VirusTotal hash lookups to check if a file has been seen
and classified by the security community.
"""

from .virustotal import VirusTotal

__all__ = ["VirusTotal"]
