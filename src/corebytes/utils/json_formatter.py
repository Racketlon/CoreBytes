"""
JSON Formatter Module
"""

import json
import ast
from pathlib import Path


class JSONFormatter:
    def __init__(self) -> None:
        pass

    def get_data(self, file: Path | str):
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
                    data = json.loads(content)["data"]
                except json.JSONDecodeError:
                    # parses a string into a Python data structure and then extracts a specific key
                    data = ast.literal_eval(content)["data"]
            return data
        elif isinstance(file, str):
            try:
                data = json.loads(file)["data"]
            except json.JSONDecodeError:
                # parses a string into a Python data structure and then extracts a specific key
                data = ast.literal_eval(file)["data"]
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
