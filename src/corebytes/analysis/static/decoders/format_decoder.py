"""
Format Decoder Module

Detects and decodes common text-encoded payloads.

Attackers sometimes pass shellcode through a text encoding layer
to evade network-level detection (snort, suricata) or to fit the
payload into constrained fields like HTTP headers or registry keys.

Supported formats:
  - Base64:    Standard base64 with '=' padding
  - Hex:       Lowercase or uppercase hex (e.g., "fc4883e4f0")
  - Unicode:   UTF-16-LE (every other byte is null)
"""

import base64
import re

from corebytes.analysis.rust_engine import (
    RustEngineUnavailable,
    load_engine,
    run_with_engine_fallback,
)
from corebytes.analysis.static.decoders.base_decoder import BaseDecoder
from corebytes.analysis.static.decoders.decoder_result import DecoderResult


class FormatDecoder(BaseDecoder):
    """
    Detects and decodes common text-encoded payloads.

    Each format has its own detection method to identify the encoding
    type before attempting to decode.

    """

    def __init__(self) -> None:
        self.name = "format_decoder"
        # Native engine (Rust) when available; the pure-Python detector is the
        # parity reference and the fail-closed fallback (CLAUDE.md §3.2, inv. 8).
        try:
            self._engine = load_engine()
        except RustEngineUnavailable:
            self._engine = None

    def _is_base64(self, data: bytes) -> bool:
        """
        Check if data is valid Base64 text (ASCII with A-Za-z0-9+/=).

        Base64 encodes binary data into 6-bit ASCII characters.
        Each 3 bytes of input become 4 characters of output, padded
        with '=' to maintain 4-character alignment. Shellcode is often
        Base64-encoded to pass through text-only protocols like HTTP.

        Args:
            data (bytes): The raw bytes to check

        Returns:
            bool: True if data looks like valid Base64

        """
        if len(data) < 4:
            return False
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return False
        return len(text) % 4 == 0 and bool(re.match(r"^[A-Za-z0-9+/]*={0,2}$", text))

    def _is_hex(self, data: bytes) -> bool:
        """
        Check if data is valid hex-encoded text (0-9, A-F, a-f).

        Args:
            data (bytes): The raw bytes to check

        Returns:
            bool: True if data looks like valid hex encoding

        """
        if len(data) < 2:
            return False
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return False
        return len(text) % 2 == 0 and bool(re.match(r"^[0-9A-Fa-f]+$", text))

    def _is_unicode(self, data: bytes) -> bool:
        """
        Check if data looks like UTF-16-LE encoded ASCII.

        UTF-16-LE stores ASCII chars as [char, 0x00] pairs.
        We check:
        - Even total length
        - At least 25% null bytes in the high-byte positions (odd indices)
        - At least 12.5% printable ASCII in the low-byte positions (even indices)

        Why 25% and 12.5%? In a pure UTF-16-LE ASCII string, every other
        byte is null (50% null rate). We set a lower bound to account for
        mixed content where some bytes may have been overwritten.

        Args:
            data (bytes): The raw bytes to check

        Returns:
            bool: True if data looks like UTF-16-LE encoded ASCII

        """
        if len(data) < 4 or len(data) % 2 != 0:
            return False
        nulls = sum(1 for i in range(1, len(data), 2) if data[i] == 0)
        printables = sum(
            1 for i in range(0, len(data), 2) if ord(" ") <= data[i] <= ord("~")
        )
        return nulls >= len(data) // 4 and printables >= len(data) // 8

    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Decode text-encoded shellcode back to raw bytes.

        Dispatches to the native engine when available, else to the pure-Python
        reference; both return the same ``DecoderResult`` on the parity corpus
        (§3.2).

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded_data on success, or
                error_message describing which format was not found

        """
        if self._engine is not None:
            # On any engine error, fall back to the Python reference so detection
            # still happens (no contract exception — both return a result).
            return run_with_engine_fallback(
                lambda: self._decode_rust(shellcode),
                lambda: self._decode_python(shellcode),
                context="format_decode",
            )
        return self._decode_python(shellcode)

    def _decode_rust(self, shellcode: bytes) -> DecoderResult:
        """
        Detect and reverse a text encoding with the native engine.

        The engine returns the detected ``encoder_type`` and decoded bytes (or
        ``None``); this wrapper formats them into the same ``DecoderResult`` the
        Python reference produces.

        Args:
            shellcode (bytes): The encoded shellcode bytes.

        Returns:
            DecoderResult: The decode, or a failure with "No known format
                detected".

        """
        hit = self._engine.format_decode(shellcode)
        if hit is None:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message="No known format detected",
            )
        return DecoderResult(
            success=True,
            decoded_data=hit["decoded"],
            decoder_name=self.name,
            metadata={"encoder_type": hit["encoder_type"]},
        )

    def _decode_python(self, shellcode: bytes) -> DecoderResult:
        """
        Detect and reverse a text encoding in pure Python (the parity reference).

        Tries each format in order (Hex -> Base64 -> Unicode).
        Hex is tried before Base64 because every hex string is also a valid
        Base64 string (hex uses only 0-9A-Fa-f, which is a strict subset of
        the Base64 alphabet). Validating hex first avoids decoding a hex
        string as Base64 and getting wrong bytes.

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded_data on success, or
                error_message describing which format was not found

        """
        if self._is_hex(shellcode):
            decoded = bytes.fromhex(shellcode.decode("ascii"))
            return DecoderResult(
                success=True,
                decoded_data=decoded,
                decoder_name=self.name,
                metadata={"encoder_type": "hex"},
            )

        if self._is_base64(shellcode):
            decoded = base64.b64decode(shellcode.decode("ascii"))
            return DecoderResult(
                success=True,
                decoded_data=decoded,
                decoder_name=self.name,
                metadata={"encoder_type": "base64"},
            )

        if self._is_unicode(shellcode):
            stripped = bytes([shellcode[i] for i in range(0, len(shellcode), 2)])
            return DecoderResult(
                success=True,
                decoded_data=stripped,
                decoder_name=self.name,
                metadata={"encoder_type": "unicode"},
            )

        return DecoderResult(
            success=False,
            decoded_data=None,
            decoder_name=self.name,
            metadata={},
            error_message="No known format detected",
        )
