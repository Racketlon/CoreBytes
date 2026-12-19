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

import pefile

from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine


class Entropy:
    """
    Shannon entropy calculator for binary data.

    Scores range from 0.0 (all bytes identical, e.g. NOP slides) to
    8.0 (uniform byte distribution, typical of encrypted content).

    The hot byte-counting loop runs in the native engine
    (``corebytes_engine.shannon_entropy``) when it is available; otherwise the
    pure-Python reference in :meth:`_shannon_entropy_python` is used. The two
    return identical values (enforced by ``tests/parity``), and the engine is a
    leaf computation that returns a float only - it sets no verdict or marker
    (CLAUDE.md §3.2, invariant 9).

    """

    def __init__(self) -> None:
        """
        Resolve the native engine once, failing closed to the Python path.

        Returns:
            None

        """
        # Prefer the native engine for the per-byte loop; a missing or
        # schema-mismatched build is not fatal - fall back to the pure-Python
        # reference (invariant 8, fail closed to the slower-but-correct path).
        try:
            self._engine = load_engine()
        except RustEngineUnavailable:
            self._engine = None

    def calculate_shannon_entropy(self, data: bytes) -> float:
        """
        Calculate the Shannon entropy of a byte array.

        Uses the native engine when present and the pure-Python reference
        otherwise; both produce identical values. The formula (Typst):

        $$
        p (x) = H (X) = - sum_(x in cal(X)) p (x) log_(b) p (x)
        $$

        Args:
            data (bytes): The raw byte data to analyze.

        Returns:
            float: A value between 0.0 (predictable) and 8.0 (random/encrypted).

        """
        if self._engine is not None:
            # PyO3 takes a bytes object; bytes() is a no-op when data is already
            # bytes (pefile/goblin section data), a cheap copy otherwise.
            return self._engine.shannon_entropy(bytes(data))
        return self._shannon_entropy_python(data)

    def _shannon_entropy_python(self, data: bytes) -> float:
        """
        Pure-Python Shannon entropy: the reference and the fallback.

        Kept indefinitely as the implementation the Rust port is checked against
        on the parity corpus (CLAUDE.md §3.2) and as the path used when the
        engine is unavailable. Do not change it to call the engine.

        Args:
            data (bytes): The raw byte data to analyze.

        Returns:
            float: A value between 0.0 (predictable) and 8.0 (random/encrypted).

        """
        if not data:
            return 0.0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy += -p_x * math.log(p_x, 2)
        return entropy

    def get_pe_section_entropy(self, file_path: Path) -> dict[str, float]:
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
