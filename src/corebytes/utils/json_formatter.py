"""
JSON Formatter Module
"""

import json
import ast
from pathlib import Path


class JSONFormatter:
    def __init__(self) -> None:
        pass

    def get_data(self, file: Path | str, section: str | None = "data"):
        """
        Get data from JSON files

        Args:
            file (Path | str): The JSON file or JSON string to get data from

        Returns:
            Any: Loaded data from JSON file
        """
        if isinstance(file, Path):
            with open(file, "r") as f:
                content = f.read()
                try:
                    data = (
                        json.loads(content)[section]
                        if section is not None
                        else json.loads(content)
                    )
                except json.JSONDecodeError:
                    # parses a string into a Python data structure and then extracts a specific key
                    data = (
                        ast.literal_eval(content)[section]
                        if section is not None
                        else ast.literal_eval(content)
                    )
            return data
        elif isinstance(file, str):
            try:
                data = (
                    json.loads(file)[section]
                    if section is not None
                    else json.loads(file)
                )
            except json.JSONDecodeError:
                # parses a string into a Python data structure and then extracts a specific key
                data = (
                    ast.literal_eval(file)[section]
                    if section is not None
                    else ast.literal_eval(file)
                )
            return data
        return None

    def virustotal_format(self, file: Path | str) -> list:
        """
        Get sorted values from VirusTotal JSON output

        Args:
            file (Path): The file to format from VirusTotal JSON output

        Returns:
            list: Received and sorted data from VirusTotal JSON output
        """
        data = self.get_data(file)

        # Dict values are based on the VirusTotal JSON output
        attributes = data["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        results = attributes.get("last_analysis_results", {})

        file_type = attributes.get("type_extension", "unknown")
        file_hash = data["id"]

        # Categories for the file
        categories = {
            "malicious": [],
            "suspicious": [],
            "undetected": [],
            "harmless": [],
        }

        # Sort the file to the corresponding category based on
        # VirusTotal enginges and results
        for engine, result in results.items():
            cat = result.get("category", "undetected")
            if cat in categories:
                categories[cat].append((engine, result))

        return [attributes, stats, results, file_type, file_hash, categories]

    def hybrid_analysis_format(self, file: Path | str) -> list:
        data = self.get_data(file, None)

        av_detect = data["av_detect"]
        vx_family = data["vx_family"]
        threat_score = data["threat_score"]
        verdict = data["verdict"]
        signatures = [
            signature
            for signature in data["signatures"]
            if signature["threat_level"] > 0
        ]

        return [av_detect, vx_family, threat_score, verdict, signatures]
