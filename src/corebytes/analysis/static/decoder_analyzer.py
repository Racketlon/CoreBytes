"""
Decoder Analyzer Module

Provides universal decoder matching that auto-discovers all decoders
in the decoders/ directory. Simply drop new decoder files to extend detection.

Usage:
    from corebytes.analysis.static.decoder_analyzer import DecoderAnalyzer

    analyzer = DecoderAnalyzer()
    result = analyzer.decode(shellcode)
"""

from pathlib import Path
from typing import List, Optional, Dict, Any
import importlib
import inspect

from .decoders.base_decoder import BaseDecoder
from .decoders.decoder_result import DecoderResult
from .decoders.emulation_decoder import EmulationDecoder


class DecoderAnalyzer:
    """
    Universal decoder that auto-discovers all decoder implementations.

    Scans the decoders/ folder for decoder classes and tries each one.
    Decoders are tried in order until one succeeds.

    To add a new decoder:
        1. Create a new file in decoders/ folder
        2. Create a class that inherits from BaseDecoder
        3. Implement detect() and decode() methods
        4. Done! The decoder will be auto-discovered
    """

    def __init__(self):
        self.decoders_dir = Path(__file__).resolve().parent / "decoders"
        self.decoders: List[BaseDecoder] = []
        self._discover_decoders()

    def _discover_decoders(self) -> None:
        """
        Auto-discover all decoders in the decoders/ folder.

        Uses importlib to dynamically load modules and inspect to find
        classes that inherit from BaseDecoder.
        """
        if not self.decoders_dir.exists():
            self.decoders_dir.mkdir(parents=True)

        # Files that are base classes, not actual decoders
        base_files = {"base_decoder", "emulation_decoder", "decoder_result", "__init__"}

        for file_path in self.decoders_dir.glob("*.py"):
            if file_path.name.startswith("_"):
                continue
            if file_path.stem in base_files:
                continue

            # Construct module path for dynamic import
            module_name = f"corebytes.analysis.static.decoders.{file_path.stem}"

            try:
                module = importlib.import_module(module_name)

                # Find all classes in the module that inherit from BaseDecoder
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if issubclass(obj, BaseDecoder) and obj not in (
                        BaseDecoder,
                        EmulationDecoder,
                    ):
                        try:
                            decoder_instance = obj()
                            self.decoders.append(decoder_instance)
                            print(f"[+] Discovered decoder: {decoder_instance.name}")
                        except Exception as e:
                            print(f"[-] Failed to instantiate {name}: {e}")

            except Exception as e:
                print(f"[-] Failed to load decoders from {file_path.name}: {e}")

    def list_decoders(self) -> List[str]:
        """
        Get list of all available decoder names.

        Returns:
            List[str]: List of decoder names
        """
        return [d.name for d in self.decoders]

    def detect_encoder(self, shellcode: bytes) -> List[Dict[str, Any]]:
        """
        Detect which encoders might match the shellcode.

        Args:
            shellcode (bytes): The raw shellcode bytes to analyze

        Returns:
            List[Dict[str, Any]]: List of matching encoders with confidence scores
        """
        matches = []
        for decoder in self.decoders:
            try:
                if decoder.detect(shellcode):
                    matches.append(
                        {
                            "name": decoder.name,
                            "description": decoder.description,
                            "confidence": 0.8,
                        }
                    )
            except Exception:
                pass
        return matches

    def decode(
        self, shellcode: bytes, preferred_decoder: Optional[str] = None
    ) -> DecoderResult:
        """
        Try to decode shellcode using available decoders.

        First tries the preferred decoder if specified, then falls back
        to auto-detection.

        Args:
            shellcode (bytes): The raw shellcode bytes to decode
            preferred_decoder (str | None): Optional name of preferred decoder

        Returns:
            DecoderResult: Result with decoded data or error
        """
        if not shellcode or len(shellcode) < 4:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name="none",
                metadata={},
                error_message="Shellcode too small",
            )

        tried = []

        # Try preferred decoder first if specified
        if preferred_decoder:
            for decoder in self.decoders:
                if decoder.name == preferred_decoder:
                    tried.append(decoder)
                    result = decoder.decode(shellcode)
                    if result.success:
                        return result

        # Try each decoder that matches
        for decoder in self.decoders:
            if decoder in tried:
                continue
            if not decoder.detect(shellcode):
                continue

            tried.append(decoder)

            try:
                result = decoder.decode(shellcode)
                if result.success and result.decoded_data:
                    return result
            except Exception:
                pass

        return DecoderResult(
            success=False,
            decoded_data=None,
            decoder_name="none",
            metadata={"tried": [d.name for d in tried]},
            error_message="No decoder matched this shellcode",
        )
