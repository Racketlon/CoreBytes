import re

from corebytes.analysis.static.decoders.base_decoder import BaseDecoder
from corebytes.analysis.static.decoders.decoder_result import DecoderResult
from corebytes.analysis.static.entropy import Entropy

# Shellcode pattern list: strings commonly found in decoded x86 Windows
# shellcode. These include API names, DLL names, command strings, and
# protocol prefixes. When any of these appear in decoded output, it is
# strong evidence that we found the correct decryption key.
#
# Why these specific strings?
# Windows shellcode typically:
# - Loads libraries: LoadLibrary, GetProcAddress, kernel32, ntdll
# - Executes commands: cmd, powershell, WinExec, CreateProcess
# - Manipulates memory: VirtualAlloc, VirtualProtect
# - Connects back: socket, Connect, Send, Recv, http://
# - References system paths: system32, windows
#
# We avoid short generic strings like "exe" or "dll" alone — they
# appear as substrings too often in false positives. Instead we match
# ".exe" and ".dll" with leading dots, plus full API names.
SHELLCODE_PATTERNS = [
    b"http://",
    b"https://",
    b"www.",
    b"cmd",
    b"powershell",
    b".exe",
    b".dll",
    b"LoadLibrary",
    b"GetProcAddress",
    b"CreateProcess",
    b"WinExec",
    b"VirtualAlloc",
    b"VirtualProtect",
    b"kernel32",
    b"ntdll",
    b"ws2_32",
    b"wininet",
    b"urlmon",
    b"svchost",
    b"explorer",
    b"system32",
    b"windows",
    b"ReverseIoc",
    b"Shell",
    b"Recv",
    b"Send",
    b"Connect",
    b"Listen",
    b"Bind",
    b"socket",
    b"recv",
    b"send",
]

# Regex for IPv4 addresses — shellcode often embeds C2 IPs as
# null-terminated ASCII strings alongside API names.
IP_RE = re.compile(rb"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")


class MathDecoder(BaseDecoder):
    """
    Brute-force decoder for single-byte math transformations.

    Many simple encoders transform each byte with a fixed operation
    and a single-byte key:
      - XOR:   original_byte ^ key == encoded_byte
      - ADD:   (original_byte - key) & 0xFF == encoded_byte
      - SUB:   (original_byte + key) & 0xFF == encoded_byte
      - ROL:   rotate left by N bits (N in 1..7)

    How it works:
    1. For each method, try all 255 possible keys (or 7 bit-shifts for ROR).
    2. Score each candidate by ASCII ratio on the first 64 bytes.
    3. Take the top keys (within 2% of the best score).
    4. Validate the full decode against SHELLCODE_PATTERNS and IP_RE.
    5. Return the first match.

    Why only 1-byte keys?
    Multi-byte repeating XOR (e.g., key "ABCD") requires key-length
    detection + ciphertext-only analysis, which is a harder problem
    (Vigenère-style). This decoder focuses on the common case where
    msfvenom uses a single random byte. Multi-byte keys are handled
    by emulation (UnicornDecoder).

    The KEY_SEARCH_SAMPLE = 64 means we only brute-force the first 64
    bytes per key, greatly speeding up the search. Validation then
    runs on the full length for the candidate keys.
    """

    def __init__(self):
        self.name = "math_decoder"
        self.description = "Generic math decoder (XOR, ADD, SUB, ROL/ROR)"
        self.entropy = Entropy()
        # Entropy range for raw encoded payloads
        self.ENTROPY_MIN = 4.0  # Below this: plain text or sparse data
        self.ENTROPY_MAX = 7.5  # Above this: compressed or encrypted
        self.MIN_SAMPLE_SIZE = 16
        self.KEY_SEARCH_SAMPLE = 64  # Bytes to sample when brute-forcing keys

    def detect(self, shellcode: bytes) -> bool:
        if len(shellcode) < self.MIN_SAMPLE_SIZE:
            return False
        e = self.entropy.calculate_shannon_entropy(shellcode)
        return self.ENTROPY_MIN <= e <= self.ENTROPY_MAX

    @staticmethod
    def _ascii_ratio(data: bytes) -> float:
        """
        Fraction of bytes in the printable ASCII + whitespace range.

        Decoded x86 shellcode typically has ~60-95% printable characters
        (instruction mnemonics are binary, but embedded strings, API names,
        and DLL references are ASCII). Encoded payloads typically have
        < 20% printable characters because XOR/ADD/SUB scatters bytes
        uniformly across the 0-255 range.
        """
        if not data:
            return 0.0
        return sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13)) / len(data)

    @staticmethod
    def _known_pattern_count(data: bytes) -> int:
        """Count how many known shellcode strings appear in the decoded data."""
        return sum(1 for pat in SHELLCODE_PATTERNS if pat in data)

    @staticmethod
    def _has_ip(data: bytes) -> bool:
        """Check for embedded IPv4 addresses (C2 server identifiers)."""
        return bool(IP_RE.search(data))

    def _validate(self, decoded: bytes) -> bool:
        """
        Validate a decryption candidate.

        Returns True if:
        1. ASCII ratio >= 0.5 (more printable than binary), AND
        2a. At least one known shellcode pattern is found, OR
        2b. An IP address is found.

        Why not just ASCII ratio?
        Wrong keys can also produce high-ASCII output if the key happens
        to map bytes into the printable range. This gives false positives.
        Requiring actual shellcode strings or IPs eliminates those.
        """
        score = self._ascii_ratio(decoded)
        if score < 0.5:
            return False
        if self._known_pattern_count(decoded) > 0:
            return True
        if self._has_ip(decoded):
            return True
        return False

    def _all_candidates(self, data, transform_fn, key_range):
        """
        Score every key in key_range on the first KEY_SEARCH_SAMPLE bytes,
        then return the top candidates (within 2% of the max score).

        This two-pass approach avoids decoding the entire payload for
        every key — the full decode only runs on the ~5-10 best keys.
        """
        sample = data[: self.KEY_SEARCH_SAMPLE]
        candidates = []

        for key in key_range:
            dec = transform_fn(sample, key)
            ratio = self._ascii_ratio(dec)
            candidates.append((key, ratio))

        candidates.sort(key=lambda x: -x[1])

        max_ratio = candidates[0][1] if candidates else 0.0
        threshold = max_ratio - 0.02

        best_keys = [k for k, r in candidates if r >= threshold]

        results = []
        for key in best_keys:
            full = transform_fn(data, key)
            results.append((full, key))
        return results

    def _validate_and_return(self, decoded, key, method_name):
        return DecoderResult(
            success=True,
            decoded_data=decoded,
            decoder_name=self.name,
            metadata={
                "encoder_type": f"{method_name}_encoded",
                "method": method_name,
                "key": hex(key) if method_name != "ror" else f"rol_{key}_bits",
                "ascii_ratio": round(self._ascii_ratio(decoded), 3),
            },
        )

    @staticmethod
    def _xor(data: bytes, key: int) -> bytes:
        """XOR every byte with key."""
        return bytes([b ^ key for b in data])

    @staticmethod
    def _add(data: bytes, key: int) -> bytes:
        """Reverse of ADD encoding: subtract key from each byte."""
        return bytes([(b - key) & 0xFF for b in data])

    @staticmethod
    def _sub(data: bytes, key: int) -> bytes:
        """Reverse of SUB encoding: add key to each byte."""
        return bytes([(b + key) & 0xFF for b in data])

    @staticmethod
    def _rol(data: bytes, n: int) -> bytes:
        """Reverse of ROR encoding: rotate each byte LEFT by n bits."""
        return bytes([((b << n) | (b >> (8 - n))) & 0xFF for b in data])

    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Try all methods in order: xor -> add -> sub -> ror.

        Why this order?
        XOR is by far the most common single-byte encoding in msfvenom
        and custom packers. ADD and SUB are less common but still appear.
        ROR is rare but included for completeness.
        """
        try:
            methods = [
                ("xor", self._xor, range(1, 256)),
                ("add", self._add, range(1, 256)),
                ("sub", self._sub, range(1, 256)),
                ("ror", self._rol, range(1, 8)),
            ]

            for method_name, transform_fn, key_range in methods:
                for decoded, key in self._all_candidates(
                    shellcode, transform_fn, key_range
                ):
                    if self._validate(decoded, shellcode):
                        return self._validate_and_return(decoded, key, method_name)

            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message="Could not find valid math transformation key",
            )
        except Exception as e:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message=str(e),
            )
