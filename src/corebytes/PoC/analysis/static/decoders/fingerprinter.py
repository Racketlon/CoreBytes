"""
Fingerprinter Module

Provides signatures of encoders with name, description, category, patterns
and strategy. It also includes a identify function to identify the fingerprint
of the file.
"""

from typing import Any, Dict, List


class Fingerprinter:
    """
    Identifies specific encoder algorithms by searching for distinctive byte
    sequences at the start of shellcode.

    Pattern requirements:
    - Must be at least 2-3 consecutive bytes (single-byte opcodes like
      0xEB (JMP) or 0xE8 (CALL) are too generic and cause false positives)
    - Should appear within the first 64 bytes (the decoder stub prefix)
    - Should be an instruction sequence unique to the encoder, not a
      common x86 idiom
    """

    def __init__(self):
        # Each entry describes one encoder:
        #   name:        Short identifier used in metadata
        #   description: Human-readable name
        #   patterns:    Byte sequences to search for. Multiple patterns
        #                let us match variant forms of the same encoder.
        #   strategy:    Hint for what analysis step is needed next
        self.signatures: List[Dict[str, Any]] = [
            {
                "name": "shikata_ga_nai",
                "description": "Shikata Ga Nai polymorphic XOR encoder",
                "category": "XOR_POLYMORPHIC",
                "patterns": [
                    # 0xD9 0x74 0x24 0xF4  =  fnstenv [esp-0xc]
                    # SGN's decoder stub begins with fnstenv to get EIP
                    # without using the call instruction. It saves the
                    # FPU environment to the stack, then pops EIP via
                    # pop reg. This is the canonical SGN marker.
                    bytes([0xD9, 0x74, 0x24, 0xF4]),
                    # 0xDB 0x5C 0x24       =  fisttp dword [esp+?]
                    # Alternate SGN variant uses fisttp instead of
                    # fnstenv to avoid FPU exceptions in some sandboxes.
                    bytes([0xDB, 0x5C, 0x24]),
                ],
                "strategy": "Requires emulation — polymorphic XOR loop with variable key",
            },
            {
                "name": "x86_countdown",
                "description": "Countdown encoder (DEC + XOR loop)",
                "category": "XOR_POLYMORPHIC",
                "patterns": [
                    # 0x49 0x31  =  dec ecx ; xor [reg], reg
                    # The countdown encoder initialises ECX with the
                    # payload length, then repeatedly XOR-decodes bytes
                    # while decrementing ECX until it hits zero.
                    # 0x49 = "dec ecx" (in 32-bit mode, REX prefix in 64-bit)
                    # 0x31 = "xor r/m, r" (modrm depends on decoder variant)
                    bytes([0x49, 0x31]),
                    # 0x48 0x31  =  dec eax ; xor [reg], reg (REX.W form)
                    # Some x64 variants of the countdown encoder use
                    # REX.W prefix (0x48) before the XOR loop.
                    bytes([0x48, 0x31]),
                ],
                "strategy": "Requires emulation — countdown XOR loop",
            },
            {
                "name": "context_cpuid",
                "description": "Context-keyed CPUID encoder",
                "category": "CONTEXT_KEYED",
                "patterns": [
                    # 0x0F 0xA2  =  CPUID instruction
                    # This encoder calls CPUID with a specific input
                    # in EAX, then uses the returned vendor string or
                    # cache info as a decryption key. The key is thus
                    # host-dependent — emulation must provide a stubbed
                    # CPUID handler, not just run raw.
                    bytes([0x0F, 0xA2]),
                ],
                "strategy": "Requires emulation with CPUID hook",
            },
        ]

    def identify(self, shellcode: bytes, max_offset: int = 64) -> List[Dict[str, Any]]:
        """
        Search for known byte patterns within the first max_offset bytes.

        max_offset=64 by default: all known decoder stubs are compact
        (< ~40 bytes). Searching the full section would risk matching
        the pattern in the decoded payload body, not the stub.

        Args:
            shellcode (bytes): Shellcode to identify
            max_offset (int, optional): The maximum offset when searching for signatures in bytes. Defaults to 64 bytes.

        Returns:
            List[Dict[str, Any]]: Identified matches of the shellcode
        """
        if not shellcode:
            return []
        matches = []
        seen = set()
        for sig in self.signatures:
            for pattern in sig["patterns"]:
                if pattern in shellcode[:max_offset]:
                    if sig["name"] not in seen:
                        seen.add(sig["name"])
                        matches.append(
                            {
                                "name": sig["name"],
                                "description": sig["description"],
                                "category": sig["category"],
                                "strategy": sig["strategy"],
                            }
                        )
                    break
        return matches
