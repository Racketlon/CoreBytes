"""
VirusTotal OSINT Module

Queries the VirusTotal v3 API for file reputation lookups.
The Engine uses this to check if a file hash is known-malicious
before running the full analysis pipeline. If VirusTotal already
classified the file, we skip static/dynamic analysis and report
the known verdict.

Requires a VirusTotal API key (free tier: 4 lookups/min).
"""

import os

import requests


class VirusTotal:
    """
    VirusTotal v3 API client for file hash lookups.

    Usage:
        vt = VirusTotal(api_key="your_key")
        result = vt.get_response("file_hash_here")
        # result["data"]["attributes"]["last_analysis_stats"] for detection stats

    """

    def __init__(self, api_key: str | None = None) -> None:
        """
        Initialise the session with the API key.

        The key is read from the environment at construction time, not
        bound as an import-time default. The GUI writes new keys to
        os.environ when settings are saved, so a fresh engine picks them
        up immediately without an application restart (the old default
        argument froze the key at import and broke that on the long-lived
        Windows GUI process).

        Args:
            api_key (str | None): Explicit key; defaults to the current
                VIRUSTOTAL_API_KEY environment value.

        """
        self.API_KEY = (
            api_key if api_key is not None else os.getenv("VIRUSTOTAL_API_KEY", "")
        )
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
