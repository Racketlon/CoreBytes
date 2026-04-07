"""
Engine Module
"""

from pathlib import Path
import re

# Analysis
from corebytes.analysis.static.decoder_analyzer import DecoderAnalyzer

# Configs
from corebytes.config.configs import Env

# OSINT
from corebytes.osint.virustotal import VirusTotal

# Utils
from corebytes.utils.hashing import Hashing
from corebytes.utils.json_formatter import JSONFormatter


class Engine:
    """
    An engine to put all functions together into one working
    machine for malwares
    """

    def __init__(self) -> None:
        self.decoder_analyzer = DecoderAnalyzer()
        self.env = Env()
        self.hashing = Hashing()
        self.json_formatter = JSONFormatter()
        self.virustotal = VirusTotal(self.env.get_env_key("VIRUSTOTAL_API_KEY"))

    def osint(self, file_path: Path) -> list:
        """
        Checks a file using VirusTotal whether the file is already known as a
        malicious file or if it's clean

        Args:
            file_path (Path): Path to file

        Returns:
            list: ["Clean", "None"] if it's clean else [suggested_label, top_category]
            Or ["Unknown", "unseen"] if file not in VirusTotal database
        """
        file_hash = self.hashing.get_md5_hash(file_path)
        response = self.virustotal.get_response(file_hash)

        # Handle case where file is not in VirusTotal database
        if "error" in response:
            if response["error"].get("code") == "NotFoundError":
                return ["Unknown", "unseen"]
            return ["Error", response["error"].get("message", "unknown")]

        _, stats, _, _, _, categories = self.json_formatter.virustotal_format(
            str(response)
        )

        if int(stats["malicious"]) > 0 or int(stats["suspicious"]) > 0:
            detected_names = []

            # Extract the 'result' string from each engine's data
            # categories['malicious'] is a list of tuples: (EngineName, InfoDict)
            for _, info in categories["malicious"]:
                result_string = info.get("result")
                if result_string:
                    detected_names.append(result_string)

            # Find the "Family" name (e.g., PromptLock)
            # This joins all results and finds the most common word that isn't a generic type
            words = []
            for name in detected_names:
                # Split by non-alphanumeric chars and filter out generic terms
                parts = re.split(r"[^a-zA-Z0-9]", name)
                generics = {
                    "Trojan",
                    "Win64",
                    "Win32",
                    "Ransom",
                    "Filecoder",
                    "Gen",
                    "Generic",
                    "Agent",
                    "malicious",
                }
                words.extend([p for p in parts if p and p not in generics])

            response_dict = response.get("data", {}).get("attributes", {})

            # Access the suggested classification directly
            threat_info = response_dict.get("popular_threat_classification", {})
            suggested_label = threat_info.get("suggested_threat_label", "unknown")

            # Top category (e.g., 'trojan')
            categories = threat_info.get("popular_threat_category", [])
            top_category = categories[0]["value"] if categories else "unknown"

            return [suggested_label, top_category]

        return ["Clean", "None"]
