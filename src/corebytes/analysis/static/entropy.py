"""
Entropy Module

Calculates Shannon entropy for binary data, used to detect encoded
or encrypted content in PE/ELF sections.  High entropy (>6.0) often
indicates packed shellcode or encrypted payloads.

The THRESHOLD in configs.py sets the cut-off that the Engine uses
to classify sections as "high entropy".
"""

import math
from pathlib import Path
from typing import Dict
import pefile


class Entropy:
    """
    Shannon entropy calculator for binary data.

    Scores range from 0.0 (all bytes identical, e.g. NOP slides) to
    8.0 (uniform byte distribution, typical of encrypted content).
    """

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
        Iterates through all PE sections and calculates entropy for each.

        Args:
            file_path (Path): File path of file to get PE sections

        Returns:
            Dict[str, float]: Mapping of section names to their entropy scores
        """
        results = {}
        pe_object = pefile.PE(file_path)
        for section in pe_object.sections:
            name = section.Name.decode(errors="ignore").strip("\x00")
            results[name] = self.calculate_shannon_entropy(section.get_data())
        return results
