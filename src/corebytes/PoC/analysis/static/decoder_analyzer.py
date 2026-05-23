"""
Decoder Analyzer Module

Provides universal decoder matching that auto-discovers all decoders
in the decoders/ directory. Simply drop new decoder files to extend detection.
"""

import importlib
import inspect
from pathlib import Path
from typing import Any, Dict, List, Optional

from corebytes.analysis.static.decoders.base_decoder import BaseDecoder
from corebytes.analysis.static.decoders.decoder_result import DecoderResult

from .decoders.fingerprinter import Fingerprinter


class DecoderAnalyzer:
    """
    Orchestrates shellcode decoding across multiple decoder implementations.

    The decoding pipeline:
      1. Fast decoders first (math + format) — these are cheap and
         handle ~70% of cases (single-byte XOR, Base64, hex, Unicode).
      2. Emulation fallback — only when signalled by the caller via
         high_entropy or yara_matched flags, plus a simple size check
         as a safety net.
      3. Fingerprinting — always runs at the end to label what encoder
         was detected, even if decoding failed.

    Decoders are auto-discovered via importlib. Any file in the
    decoders/ directory that exports a BaseDecoder subclass is
    automatically loaded. This means adding a new decoder is as
    simple as dropping a .py file.

    The emulation_triggered logic:
    - high_entropy = True:   caller detected section entropy > threshold
    - yara_matched = True:   YARA rule matched this file
    - len >= 64:             safety net — any non-trivial section could
                             theoretically contain encoded shellcode.
                             This is intentionally broad; the emulation's
                             own success check provides the real guard.

    Why this ordering?
    Brute-force math decoding and format stripping are orders of magnitude
    faster than emulation (microseconds vs milliseconds). Running them
    first means we skip Unicorn entirely for simple payloads.
    """

    def __init__(self):
        self.decoders_dir = Path(__file__).resolve().parent / "decoders"
        self.decoders: List[BaseDecoder] = []
        self.fingerprinter = Fingerprinter()
        self._discover_decoders()

    def _discover_decoders(self) -> None:
        """
        Auto-discover decoder classes in the decoders/ directory.

        Scans for .py files (excluding __init__, base classes, and
        the fingerprinter), imports each module, and instantiates any
        class that inherits from BaseDecoder.

        This means contributors can add decoders by simply creating a
        new .py file in decoders/ — no registration needed.
        """
        if not self.decoders_dir.exists():
            self.decoders_dir.mkdir(parents=True)

        base_files = {"base_decoder", "decoder_result", "__init__", "fingerprinter"}

        for file_path in self.decoders_dir.glob("*.py"):
            if file_path.name.startswith("_"):
                continue
            if file_path.stem in base_files:
                continue

            module_name = f"corebytes.PoC.analysis.static.decoders.{file_path.stem}"

            try:
                module = importlib.import_module(module_name)

                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if issubclass(obj, BaseDecoder) and obj is not BaseDecoder:
                        try:
                            decoder_instance = obj()
                            self.decoders.append(decoder_instance)
                        except Exception as e:
                            print(f"Failed to instantiate {name}: {e}")
            except Exception as e:
                print(f"[-] Failed to load decoders from {file_path.name}: {e}")

    def list_decoders(self) -> List[str]:
        return [d.name for d in self.decoders]

    def detect_encoder(self, shellcode: bytes) -> List[Dict[str, Any]]:
        """
        Run detection across all decoders + fingerprinter.

        Merges results: a section can be flagged by both MathDecoder
        (entropy-based) and Fingerprinter (pattern-based) simultaneously.

        Returns a deduplicated list of {name, description} dicts.
        """
        matches = []
        for decoder in self.decoders:
            try:
                if decoder.detect(shellcode):
                    matches.append(
                        {
                            "name": decoder.name,
                            "description": decoder.description,
                        }
                    )
            except Exception:
                pass

        for match in self.fingerprinter.identify(shellcode):
            if not any(m["name"] == match["name"] for m in matches):
                matches.append(match)

        return matches

    def _find(self, name: str) -> Optional[BaseDecoder]:
        for d in self.decoders:
            if d.name == name:
                return d
        return None

    def decode(
        self,
        shellcode: bytes,
        preferred_decoder: Optional[str] = None,
        high_entropy: bool = False,
        yara_matched: bool = False,
    ) -> DecoderResult:
        """
        Decode shellcode using the available decoders.

        Pipeline:
          1. Try fast decoders (math, format) in order.
          2. If emulation_triggered, try UnicornDecoder.
          3. Always fingerprint the data for diagnostic metadata.

        Args:
            shellcode:         Raw bytes to decode
            preferred_decoder: If set, try this decoder first
            high_entropy:      Caller detected high entropy in the section
            yara_matched:      Caller detected a YARA rule match

        Returns:
            DecoderResult — success=True if any decoder produced valid output
        """
        if not shellcode or len(shellcode) < 4:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name="none",
                metadata={},
                error_message="Shellcode too small",
            )

        tried: List[str] = []
        # Fast decoders run first — they handle simple cases cheaply
        fast_order = ["math_decoder", "format_decoder"]
        decoders_to_try = fast_order[:]

        if preferred_decoder and preferred_decoder not in decoders_to_try:
            decoders_to_try.insert(0, preferred_decoder)

        for name in decoders_to_try:
            decoder = self._find(name)
            if decoder is None:
                continue
            tried.append(name)
            try:
                result = decoder.decode(shellcode)
                if result.success and result.decoded_data:
                    return result
            except Exception:
                pass

        # Emulation is expensive — only trigger when there's evidence
        # of encoded content. The len >= 64 is a safety net that catches
        # sections too large to be plain code but which weren't flagged
        # by entropy or YARA (e.g., opt_sub, alpha_mixed low-entropy).
        emulation_triggered = high_entropy or yara_matched or len(shellcode) >= 64

        if emulation_triggered:
            unicorn_decoder = self._find("unicorn_decoder")
            if unicorn_decoder:
                tried.append("unicorn_decoder")
                try:
                    result = unicorn_decoder.decode(shellcode)
                    if result.success and result.decoded_data:
                        return result
                except Exception:
                    pass

        # Always fingerprint for diagnostics, even on failure
        fingerprints = self.fingerprinter.identify(shellcode)

        return DecoderResult(
            success=False,
            decoded_data=None,
            decoder_name="none",
            metadata={
                "tried": tried,
                "encoders_detected": fingerprints,
            },
            error_message="No decoder could decode this shellcode",
        )
