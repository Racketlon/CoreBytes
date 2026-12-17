"""
Math Decoder Module

We try to decode shellcode that was encoded with single-byte math
operations. Common encoders in msfvenom and custom packers use XOR,
ADD, SUB, ROL, or ROR with a single-byte key.

We try all 255 possible keys for each operation and return the
candidate with the highest printable ASCII ratio. The caller (Engine)
passes the decoded result to IoC extraction and the AI for final
judgment, so we do not validate patterns here.

Multi-byte repeating XOR requires key-length detection and
ciphertext-only analysis (Vigenère-style). We handle only
single-byte keys. Multi-byte is left to UnicornDecoder.
"""

import re

from corebytes.analysis.rust_engine import (
    RustEngineUnavailable,
    load_engine,
    run_with_engine_fallback,
)
from corebytes.analysis.static.decoders.base_decoder import BaseDecoder
from corebytes.analysis.static.decoders.decoder_result import DecoderResult
from corebytes.config.configs import (
    DECODER_PY_MAX_DECODE_BYTES,
    MATH_DECODER_PRINTABLE_THRESHOLD,
)

# Map every printable byte (visible ASCII plus tab/newline/carriage return)
# to 0 and everything else to 1, so bytes.translate(...).count(0) yields the
# printable count at C speed instead of a per-byte Python loop.
_PRINTABLE_TABLE = bytes(
    0 if (32 <= i <= 126 or i in (9, 10, 13)) else 1 for i in range(256)
)

# Equivalent to scanning for a run of 4+ consecutive ASCII letters, in C.
_LETTER_RUN = re.compile(rb"[A-Za-z]{4}")

_ALL_BYTES = range(256)


class MathDecoder(BaseDecoder):
    """
    Try all single-byte math transformations to decode shellcode.

    """

    def __init__(self) -> None:
        self.name = "math_decoder"
        # Native engine (Rust) when available; the pure-Python brute force is the
        # parity reference and the fail-closed fallback (CLAUDE.md §3.2, inv. 8).
        try:
            self._engine = load_engine()
        except RustEngineUnavailable:
            self._engine = None

    def _printable_ratio(self, data: bytes) -> float:
        """
        Fraction of bytes in the printable ASCII range.

        Null bytes are excluded from the count. Why? Shellcode uses
        null-terminated strings for API names and DLL paths. Without
        this exclusion, the correct key would score lower than false
        keys that map null positions to random printable chars.

        Printable range: ord(' ') to ord('~') (visible ASCII 32-126),
        plus whitespace (tab, newline, carriage return). Everything
        else (control chars, high bytes) is non-printable.

        Args:
            data (bytes): Decoded bytes to evaluate.

        Returns:
            float: Ratio of printable non-null bytes to total non-null
                bytes, or 0.0 if all bytes are null (division by zero guard)

        """
        printable = data.translate(_PRINTABLE_TABLE).count(0)

        total = len(data) - data.count(0)

        if total == 0:
            return 0.0

        return printable / total

    def _has_letter_run(self, data: bytes) -> bool:
        """
        Check for a run of 4+ consecutive ASCII letters (A-Z or a-z).

        Goal: Filter out wrong-key output that happens to be printable
        but has no real identifier-like structure. Real decoded shellcode
        contains long identifier strings like "LoadLibraryA" or
        "VirtualProtect". Random printable output from a wrong key
        rarely forms 4+ consecutive ASCII letters.

        Args:
            data (bytes): Decoded bytes to check.

        Returns:
            bool: True if at least one run of 4 consecutive letters was found

        """
        return _LETTER_RUN.search(data) is not None

    def _xor(self, data: bytes, key: int) -> bytes:
        """
        Reverse XOR encoding: XOR each byte with key.

        XOR is symmetric — applying the same key twice restores
        the original. If the shellcode was encoded as 'byte ^ key',
        we decode with 'encoded ^ key'.

        Args:
            data (bytes): Encoded shellcode bytes.
            key (int): Single-byte key (0-255).

        Returns:
            bytes: Decoded data with XOR removed

        """
        return data.translate(bytes(b ^ key for b in _ALL_BYTES))

    def _add(self, data: bytes, key: int) -> bytes:
        """
        Reverse ADD encoding: subtract key from each byte.

        If the shellcode was encoded as '(byte + key) & 0xFF',
        we decode with '(encoded - key) & 0xFF'.

        Args:
            data (bytes): Encoded shellcode bytes.
            key (int): Single-byte key (0-255).

        Returns:
            bytes: Decoded data with addition reversed

        """
        return data.translate(bytes((b - key) & 0xFF for b in _ALL_BYTES))

    def _sub(self, data: bytes, key: int) -> bytes:
        """
        Reverse SUB encoding: add key to each byte.

        If the shellcode was encoded as '(byte - key) & 0xFF',
        we decode with '(encoded + key) & 0xFF'.

        Args:
            data (bytes): Encoded shellcode bytes.
            key (int): Single-byte key (0-255).

        Returns:
            bytes: Decoded data with subtraction reversed

        """
        return data.translate(bytes((b + key) & 0xFF for b in _ALL_BYTES))

    def _ror(self, data: bytes, n: int) -> bytes:
        """
        Reverse ROL encoding: rotate each byte RIGHT by n bits.

        If the shellcode was encoded as '(byte << n) | (byte >> (8-n))',
        we decode with '(encoded >> n) | (encoded << (8-n))'.

        Args:
            data (bytes): Encoded shellcode bytes.
            n (int): Number of bits to rotate (1-7).

        Returns:
            bytes: Decoded data with left-rotation reversed

        """
        return data.translate(
            bytes(((b >> n) | (b << (8 - n))) & 0xFF for b in _ALL_BYTES)
        )

    def _rol(self, data: bytes, n: int) -> bytes:
        """
        Reverse ROR encoding: rotate each byte LEFT by n bits.

        If the shellcode was encoded as '(byte >> n) | (byte << (8-n))',
        we decode with '(encoded << n) | (encoded >> (8-n))'.

        Args:
            data (bytes): Encoded shellcode bytes.
            n (int): Number of bits to rotate (1-7).

        Returns:
            bytes: Decoded data with right-rotation reversed

        """
        return data.translate(
            bytes(((b << n) | (b >> (8 - n))) & 0xFF for b in _ALL_BYTES)
        )

    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Try all 5 methods and return the result with the highest printable ratio.

        Goal: Find the single-byte key and method that produces the most
        printable ASCII output from the encoded shellcode. Printable output
        is what the original shellcode looks like after the encoder is reversed.

        The brute force dispatches to the native engine when available, else to
        the pure-Python reference; both return the same ``DecoderResult`` on the
        parity corpus (§3.2). The ``len < 4`` guard is shared here so the two
        failure messages ("too small" vs "no transformation") are unchanged.

        Args:
            shellcode (bytes): Raw bytes to decode.

        Returns:
            DecoderResult: Result with success=True and decoded_data if a
                valid transformation was found. success=False with error
                message if shellcode is too small or no method produced
                output meeting the printable ratio and letter-run filters.

        """
        if len(shellcode) < 4:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message="Shellcode too small",
            )

        if self._engine is not None:
            # On any engine error, fall back to the Python reference so a decode
            # still happens (no contract exception here — both return a result).
            return run_with_engine_fallback(
                lambda: self._decode_rust(shellcode),
                lambda: self._decode_python(shellcode),
                context="math_decode",
            )
        return self._decode_python(shellcode)

    def _decode_rust(self, shellcode: bytes) -> DecoderResult:
        """
        Brute-force the encoders with the native engine.

        The engine returns the winning method, key, printable ratio and decoded
        bytes (or ``None``); this wrapper formats them into the same
        ``DecoderResult`` the Python reference produces — the key as a hex string
        and the ratio rounded to three places. The printable-ratio threshold is
        passed from the Python config, never duplicated in Rust (§6).

        Args:
            shellcode (bytes): Raw bytes to decode (``len >= 4``).

        Returns:
            DecoderResult: The winning transform, or a failure with
                "No valid math transformation found".

        """
        hit = self._engine.math_decode(shellcode, MATH_DECODER_PRINTABLE_THRESHOLD)
        if hit is None:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message="No valid math transformation found",
            )
        return DecoderResult(
            success=True,
            decoded_data=hit["decoded"],
            decoder_name=self.name,
            metadata={
                "method": hit["method"],
                "key": hex(hit["key"]),
                "printable_ratio": round(hit["printable_ratio"], 3),
            },
        )

    def _decode_python(self, shellcode: bytes) -> DecoderResult:
        """
        Brute-force the encoders in pure Python (the parity reference).

        Methods are tried in order: xor, add, sub, ror, rol. XOR is first
        because it is the most common encoder in the wild. Within each method,
        keys are tried 1 to 255 — when ratios are equal, the later key
        (higher value) replaces the earlier one because 0xFF is more common
        in real encoders than 0x01. Across methods, only strictly better
        ratios replace — method order acts as the priority.

        Args:
            shellcode (bytes): Raw bytes to decode (``len >= 4``).

        Returns:
            DecoderResult: The winning transform, or a failure with
                "No valid math transformation found".

        """
        # The pure-Python brute force is O(keys * bytes); cap the window so a
        # large section (passed through from the engine-sized analyzer window)
        # cannot hang this fallback path. The engine path has no such cap.
        if len(shellcode) > DECODER_PY_MAX_DECODE_BYTES:
            shellcode = shellcode[:DECODER_PY_MAX_DECODE_BYTES]

        # Methods in order: xor first (most common encoder), then add, sub, ror, rol
        methods = [
            ("xor", self._xor, range(1, 256)),
            ("add", self._add, range(1, 256)),
            ("sub", self._sub, range(1, 256)),
            ("ror", self._ror, range(1, 8)),
            ("rol", self._rol, range(1, 8)),
        ]

        best_result = None
        best_ratio = 0.0

        # For each method, find the best key using per-method tracking.
        # Within a method, equal ratios replace because we want higher
        # key values (0xFF is more common than 0x01 in real encoders).
        # Across methods, only strictly better ratios replace so that
        # method order acts as priority (xor > add > sub > ror > rol).
        for method_name, transform_fn, key_range in methods:
            method_decoded = None
            method_key = None
            method_ratio = 0.0

            # Try every key for this method
            for key in key_range:
                decoded = transform_fn(shellcode, key)
                ratio = self._printable_ratio(decoded)

                # Filter: 40% printable ratio AND 4+ consecutive ASCII letters.
                # A wrong key produces random bytes that rarely satisfy both.
                if (
                    ratio >= MATH_DECODER_PRINTABLE_THRESHOLD
                    and self._has_letter_run(decoded)
                    and ratio >= method_ratio
                ):
                    method_ratio = ratio
                    method_key = key
                    method_decoded = decoded

            # If this method found something better than global best, keep it
            if method_decoded and method_ratio > best_ratio:
                best_ratio = method_ratio
                best_result = DecoderResult(
                    success=True,
                    decoded_data=method_decoded,
                    decoder_name=self.name,
                    metadata={
                        "method": method_name,
                        "key": hex(method_key),
                        "printable_ratio": round(method_ratio, 3),
                    },
                )

        if best_result is not None:
            return best_result

        return DecoderResult(
            success=False,
            decoded_data=None,
            decoder_name=self.name,
            metadata={},
            error_message="No valid math transformation found",
        )
