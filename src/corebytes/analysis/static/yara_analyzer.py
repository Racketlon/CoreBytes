"""
YARA Analyzer Module

Provides universal YARA rule matching that auto-discovers all rules
in the yara/ directory. Simply drop new .yar files to extend detection.

Usage:
    analyzer = YaraAnalyzer()
    result = analyzer.scan("malware.exe")
"""

from pathlib import Path

import yara

from corebytes.config.configs import (
    YARA_THREAT_HIGH_MATCHES,
    YARA_THREAT_SUSPICIOUS_MATCHES,
)


class YaraAnalyzer:
    """
    Universal YARA scanner that auto-discovers rules from the yara/ folder.

    Each .yar file in the yara/ folder becomes a rule.
    Drop new .yar files to extend detection without code changes.

    """

    def __init__(self) -> None:
        """
        Initialise the YARA scanner.

        Discovers all .yar files in the yara/ folder next to this
        module and compiles them into a single rule set.

        """
        self.rules_dir = Path(__file__).resolve().parent / "yara"
        self._ensure_rules_dir()
        self.rules = self._compile_rules()

    def _ensure_rules_dir(self) -> None:
        """
        Create yara/ folder if it doesn't exist.
        """
        if not self.rules_dir.exists():
            self.rules_dir.mkdir(parents=True)

    def _get_rules_map(self) -> dict[str, Path]:
        """
        Get mapping of rule names to file paths.
        """
        return {p.stem: p for p in self.rules_dir.glob("*.yar*")}

    def _compile_rules(self) -> yara.Rules:
        """
        Compile all YARA rules from the yara/ folder.
        """
        rules_map = self._get_rules_map()
        if not rules_map:
            raise ValueError("No YARA rules found in yara/ directory")
        return yara.compile(
            filepaths={name: str(path) for name, path in rules_map.items()}
        )

    def list_rules(self) -> list[str]:
        """
        List all available YARA rules.
        """
        return list(self._get_rules_map().keys())

    def scan(self, file_path: Path) -> dict[str, list[str]]:
        """
        Scan a file against all YARA rules.

        Args:
            file_path (Path): Path to the file to scan

        Returns:
            Dict mapping rule names to matched string patterns

        """
        matches = self.rules.match(str(file_path))
        if not matches:
            return {}
        return {match.rule: [str(s) for s in match.strings] for match in matches}

    def get_matched_rules(self, file_path: Path) -> list[str]:
        """
        Get names of rules that matched.
        """
        return list(self.scan(file_path).keys())

    def analyze(self, file_path: Path) -> dict:
        """
        Comprehensive detection analysis.

        Returns:
            Dict with threat_level, matched_rules, total_matches

        """
        matches = self.scan(file_path)
        matched_count = sum(len(strs) for strs in matches.values())

        if len(matches) >= YARA_THREAT_HIGH_MATCHES:
            threat_level = "HIGH"
        elif len(matches) >= YARA_THREAT_SUSPICIOUS_MATCHES:
            threat_level = "SUSPICIOUS"
        else:
            threat_level = "CLEAN"

        return {
            "file": file_path,
            "threat_level": threat_level,
            "matched_rules": list(matches.keys()),
            "matched_patterns": matches,
            "total_matches": matched_count,
            "is_malicious": len(matches) > 0,
        }
