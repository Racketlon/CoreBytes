"""
VirusTotal OSINT Module

Queries the VirusTotal v3 API for file reputation lookups.
The Engine uses this to check if a file hash is known-malicious
before running the full analysis pipeline. If VirusTotal already
classified the file, we skip static/dynamic analysis and report
the known verdict.

Requires a VirusTotal API key (free tier: 4 lookups/min).
"""

import requests

from corebytes.config.configs import VIRUSTOTAL_API_KEY


class VirusTotal:
    """
    VirusTotal v3 API client for file hash lookups.

    Usage:
        vt = VirusTotal(api_key="your_key")
        result = vt.get_response("file_hash_here")
        # result["data"]["attributes"]["last_analysis_stats"] for detection stats
    """

    def __init__(self, api_key: str = VIRUSTOTAL_API_KEY) -> None:
        """
        Initialise the session with the API key.

        Args:
            api_key (str): VirusTotal API key (default from configs.VIRUSTOTAL_API_KEY).
        """
        self.API_KEY = api_key
        self.URL = "https://www.virustotal.com/api/v3/files"
        self.HEADERS = {"x-apikey": self.API_KEY}

    def get_response(self, filehash: str) -> dict:
        """
        Look up a file hash in VirusTotal's database.

        Args:
            filehash (str): MD5, SHA-1, or SHA-256 hash of the file.

        Returns:
            Parsed JSON response with attributes like last_analysis_stats,
            popular_threat_classification, and type_description.
            Returns {"error": {"code": "NotFoundError"}} if unseen.
        """
        response = requests.get(f"{self.URL}/{filehash}", headers=self.HEADERS)
        return response.json()
