"""
JSON Formatter Module

Parses and transforms JSON responses from VirusTotal and Hybrid
Analysis APIs into the structured format that the Engine consumes.
"""

import ast
import json
from pathlib import Path
from typing import Any


class JSONFormatter:
    """
    API response formatter.

    Handles the quirks of both VirusTotal and Hybrid Analysis JSON
    outputs, extracting the fields needed by the Engine's analysis
    pipeline.

    """

    def __init__(self) -> None:
        pass

    def get_data(self, file: Path | str, section: str | None = "data") -> Any | None:
        """
        Load JSON from a file path or inline string and extract an optional key.

        Falls back to ast.literal_eval when the content is a Python
        literal rather than strict JSON (e.g. when the response was
        captured as a repr-printed dict during testing).

        Args:
            file (Path | str): Path to a JSON file or a JSON string literal.
            section (str | None): Key to extract from the parsed object, or None
                to return the whole object.

        Returns:
            Parsed data (dict, list, etc.) or None if input is invalid.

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
                    # Fallback: content may be a Python literal (dict repr)
                    # from test fixtures rather than strict JSON.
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
                data = (
                    ast.literal_eval(file)[section]
                    if section is not None
                    else ast.literal_eval(file)
                )
            return data
        return None

    def virustotal_format(self, file: Path | str) -> list:
        """
        Parse and sort a VirusTotal JSON response.

        Args:
            file (Path | str): Path to a VirusTotal JSON file or the JSON string.

        Returns:
            [attributes, stats, results, file_type, file_hash, categories]
            where categories is a dict grouping engines by verdict.

        """
        data = self.get_data(file)

        attributes = data["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        results = attributes.get("last_analysis_results", {})

        file_type = attributes.get("type_extension", "unknown")
        file_hash = data["id"]

        # Sort engine results into buckets by their verdict category
        # so downstream code can check e.g. "malicious" count.
        categories: dict[str, list] = {
            "malicious": [],
            "suspicious": [],
            "undetected": [],
            "harmless": [],
        }

        for engine, result in results.items():
            cat = result.get("category", "undetected")
            if cat in categories:
                categories[cat].append((engine, result))

        return [attributes, stats, results, file_type, file_hash, categories]

    def hybrid_analysis_format(self, file: Path | str) -> list:
        """
        Parse a Hybrid Analysis report summary JSON.

        Args:
            file (Path | str): Path to a Hybrid Analysis JSON file or the JSON string.

        Returns:
            [av_detect, vx_family, threat_score, verdict, signatures]
            where signatures is filtered to only entries with threat_level > 0.

        """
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
