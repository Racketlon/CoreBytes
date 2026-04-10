"""
Entropy Module
"""

import math
from pathlib import Path
from typing import Dict
import pefile


class Entropy:
    def __init__(self) -> None:
        pass

    def calculate_shannon_entropy(self, data: bytes) -> float:
        """
        Calculates the Shannon Entropy of a byte array using this formula:

        $$
        p (x) = H (X) = - sum_(x in cal(X)) p (x) log_(b) p (x)
        $$

        (This formula is written in Typst)

        Args:
            data (bytes): The raw byte data to analyze

        Returns:
            float: A value between 0.0 (predictable) and 8.0 (random/encrypted)
        """
        if not data:
            return 0.0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy += -p_x * math.log(p_x, 2)
        return entropy

    def get_pe_section_entropy(self, file_path: Path) -> Dict[str, float]:
        """
        Iterates through all PE sections and calculates entropy for each

        Args:
            file_path (Path): File path of file to get PE sections

        Returns:
            Dict[str, float]: Mapping of section names to their entropy scores
        """
        results = {}
        pe_object = pefile.PE(file_path)
        for section in pe_object.sections:
            # Clean null bytes from section name
            name = section.Name.decode(errors="ignore").strip("\x00")
            results[name] = self.calculate_shannon_entropy(section.get_data())
        return results
