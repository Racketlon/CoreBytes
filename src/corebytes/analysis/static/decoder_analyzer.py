"""
Decoder Analyzer Module

Runs all 3 decoders on the same shellcode and returns every result.
No early exit. IoC extractor receives all decoded versions and picks
the best one.

Sequence:
  1. MathDecoder:     brute-force single-byte XOR/add/sub/ROR
  2. FormatDecoder:   Base64, hex, Unicode, alphanumeric stripping
  3. UnicornDecoder:  CPU emulation (only when triggered)
"""

from typing import Dict, Optional

from corebytes.analysis.static.decoders.format_decoder import FormatDecoder
from corebytes.analysis.static.decoders.math_decoder import MathDecoder
from corebytes.analysis.static.decoders.unicorn_decoder import UnicornDecoder


class DecoderAnalyzer:
    """
    Runs all decoders against the same shellcode and returns every result.

    The caller (Engine) passes all decoded versions to IoC extractor
    which picks the one with the most indicators.
    """

    def __init__(self) -> None:
        """Initialize all decoders."""
        self.math_decoder = MathDecoder()
        self.format_decoder = FormatDecoder()
        self.unicorn_decoder = UnicornDecoder()

    def decode(
        self,
        shellcode: bytes,
        high_entropy: bool = False,
        yara_matched: bool = False,
    ) -> Dict[str, Optional[bytes]]:
        """
        Run all decoders and return every decoded version.

        Decoders that fail return None.  UnicornDecoder only runs when
        high_entropy, yara_matched, or len >= 64 (it is expensive).

        Args:
            shellcode (bytes): Raw bytes to decode
            high_entropy (bool): Caller detected high entropy in the section
            yara_matched (bool): Caller detected a YARA rule match

        Returns:
            Dict mapping decoder name -> decoded bytes or None
        """
        versions: Dict[str, Optional[bytes]] = {
            "math_decoder": None,
            "format_decoder": None,
            "unicorn_decoder": None,
        }

        if not shellcode or len(shellcode) < 4:
            return versions

        try:
            result = self.math_decoder.decode(shellcode)
            if result.success and result.decoded_data:
                versions["math_decoder"] = result.decoded_data
        except Exception:
            pass

        try:
            result = self.format_decoder.decode(shellcode)
            if result.success and result.decoded_data:
                versions["format_decoder"] = result.decoded_data
        except Exception:
            pass

        emulation_triggered = high_entropy or yara_matched or len(shellcode) >= 64
        if emulation_triggered:
            try:
                result = self.unicorn_decoder.decode(shellcode)
                if result.success and result.decoded_data:
                    versions["unicorn_decoder"] = result.decoded_data
            except Exception:
                pass

        return versions
