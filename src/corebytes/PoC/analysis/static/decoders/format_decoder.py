"""
Format Decoder Module

Detects and decodes common text-encoded payloads and returns
them in the DecoderResult format.
"""

import base64
import re

from corebytes.analysis.static.decoders.base_decoder import BaseDecoder
from corebytes.analysis.static.decoders.decoder_result import DecoderResult


class FormatDecoder(BaseDecoder):
    """
    Detects and decodes common text-encoded payloads.

    Attackers sometimes pass shellcode through a text encoding layer
    to evade network-level detection (snort, suricata) or to fit the
    payload into constrained fields like HTTP headers or registry keys.

    Supported formats:
      - Base64:    Standard base64 with '=' padding
      - Hex:       Lowercase or uppercase hex (e.g., "fc4883e4f0")
      - Unicode:   UTF-16-LE (every other byte is null)
      - Alphanumeric:  Only A-Z, a-z, 0-9 (detected but not decoded)

    Why detect() returns True for alphanumeric but decode() returns
    success=False:
    Alphanumeric shellcode (e.g. msfvenom's alpha_mixed/alpha_upper)
    is not a simple text encoding — it's a complex decoder stub written
    using only printable characters that self-modifies at runtime.
    We detect it here to provide a clear diagnostic, but actual
    decoding requires the UnicornDecoder.
    """

    def __init__(self):
        self.name = "format_decoder"
        self.description = "Generic format decoder (Base64, Hex, Unicode)"
        self.MIN_SAMPLE_SIZE = 8

    def _is_base64(self, data: bytes) -> bool:
        """Check if data is valid Base64 text (ASCII with A-Za-z0-9+/=)."""
        if len(data) < 4:
            return False
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return False
        # Base64 length must be a multiple of 4; padding is 0-2 '=' chars
        return len(text) % 4 == 0 and bool(re.match(r"^[A-Za-z0-9+/]*={0,2}$", text))

    def _is_hex(self, data: bytes) -> bool:
        """Check if data is valid hex-encoded text (0-9, A-F, a-f)."""
        if len(data) < 2:
            return False
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return False
        # Hex length must be even (each byte = 2 chars)
        return len(text) % 2 == 0 and bool(re.match(r"^[0-9A-Fa-f]+$", text))

    def _is_unicode(self, data: bytes) -> bool:
        """Check if data looks like UTF-16-LE encoded ASCII.

        UTF-16-LE stores ASCII chars as [char, 0x00] pairs.
        We check:
        - Even total length
        - At least 25% null bytes in the high-byte positions (odd indices)
        - At least 12.5% printable ASCII in the low-byte positions (even indices)
        """
        if len(data) < 4 or len(data) % 2 != 0:
            return False
        nulls = sum(1 for i in range(1, len(data), 2) if data[i] == 0)
        printables = sum(1 for i in range(0, len(data), 2) if 32 <= data[i] <= 126)
        return nulls >= len(data) // 4 and printables >= len(data) // 8

    def _is_alphanumeric(self, data: bytes) -> bool:
        """Check if every byte is in [0-9A-Za-z] (ASCII letters and digits)."""
        if len(data) < 4:
            return False
        # 0-9=48-57, A-Z=65-90, a-z=97-122
        return all(48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122 for b in data)

    def detect(self, shellcode: bytes) -> bool:
        if len(shellcode) < self.MIN_SAMPLE_SIZE:
            return False
        return any(
            [
                self._is_base64(shellcode),
                self._is_hex(shellcode),
                self._is_unicode(shellcode),
                self._is_alphanumeric(shellcode),
            ]
        )

    def decode(self, shellcode: bytes) -> DecoderResult:
        try:
            if self._is_base64(shellcode):
                try:
                    decoded = base64.b64decode(shellcode.decode("ascii"))
                    return DecoderResult(
                        success=True,
                        decoded_data=decoded,
                        decoder_name=self.name,
                        metadata={"encoder_type": "base64"},
                    )
                except Exception:
                    pass

            if self._is_hex(shellcode):
                try:
                    decoded = bytes.fromhex(shellcode.decode("ascii"))
                    return DecoderResult(
                        success=True,
                        decoded_data=decoded,
                        decoder_name=self.name,
                        metadata={"encoder_type": "hex"},
                    )
                except Exception:
                    pass

            if self._is_unicode(shellcode):
                # Strip high bytes (nulls) to recover ASCII
                stripped = bytes([shellcode[i] for i in range(0, len(shellcode), 2)])
                return DecoderResult(
                    success=True,
                    decoded_data=stripped,
                    decoder_name=self.name,
                    metadata={"encoder_type": "unicode"},
                )

            if self._is_alphanumeric(shellcode):
                return DecoderResult(
                    success=False,
                    decoded_data=None,
                    decoder_name=self.name,
                    metadata={
                        "encoder_type": "alphanumeric",
                        "note": "Detected alphanumeric shellcode — requires emulation to decode",
                    },
                    error_message="Alphanumeric decoder requires emulation",
                )

            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message="No known format detected",
            )
        except Exception as e:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message=str(e),
            )
