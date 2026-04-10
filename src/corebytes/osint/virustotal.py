"""
VirusTotal Module
"""

import requests

from corebytes.config.configs import VIRUSTOTAL_API_KEY


class VirusTotal:
    """
    VirusTotal class
    This class is used for OSINT (Open Source Intelligence).
    For this we use VirusTotal as our OSINT.
    """

    def __init__(self, api_key: str = VIRUSTOTAL_API_KEY) -> None:
        """
        Basic configs to get VirusTotal to work

        Args:
            api_key (str): The API key for VirusTotal
        """
        self.API_KEY = api_key
        self.URL = "https://www.virustotal.com/api/v3/files"
        self.HEADERS = {"x-apikey": self.API_KEY}

    def get_response(self, filehash: str):
        """
        Get the response from VirusTotal service.

        Args:
            filehash (str): The file hash of a file

        Returns:
            Any: The response from VirusTotal as JSON
        """
        response = requests.get(f"{self.URL}/{filehash}", headers=self.HEADERS)
        return response.json()
