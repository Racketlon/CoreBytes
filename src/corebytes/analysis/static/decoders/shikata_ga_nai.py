"""
Shikata Ga Nai Decoder

Detects and decodes Shikata Ga Nai polymorphic XOR encoded shellcode.
This is one of the most common polymorphic encoders used by malware.

Detection: FNSTENV instruction (D9 74 24) - GetPC stub
Decoding: Emulation-based memory comparison
"""

from unicorn import UC_HOOK_MEM_WRITE, x86_const

from .decoder_result import DecoderResult
from .emulation_decoder import EmulationDecoder


class ShikataGaNaiDecoder(EmulationDecoder):
    """
    Decoder for Shikata Ga Nai encoded shellcode.

    Shikata Ga Nai characteristics:
        1. Uses FNSTENV to get current EIP (GetPC stub)
        2. XOR loop with rolling key for decryption
        3. Polymorphic - decoder stub changes every time
    """

    def __init__(self):
        super().__init__()
        self.name = "shikata_ga_nai"
        self.description = "Shikata Ga Nai polymorphic XOR encoder"
        self.detection_patterns = [
            bytes([0xD9, 0x74, 0x24]),
            bytes([0xD9, 0x74, 0x24, 0xF4]),
            bytes([0xDB, 0x5C, 0x24]),
        ]

    def detect(self, shellcode: bytes) -> bool:
        """
        Detect if shellcode is Shikata Ga Nai encoded.

        Looks for the FNSTENV instruction which is the GetPC stub.

        Args:
            shellcode (bytes): The raw shellcode bytes to analyze

        Returns:
            bool: True if shellcode contains Shikata Ga Nai patterns
        """
        if len(shellcode) < 8:
            return False

        for pattern in self.detection_patterns:
            if pattern in shellcode[:64]:
                return True

        fnstenv_pos = shellcode.find(bytes([0xD9, 0x74, 0x24]))
        return fnstenv_pos != -1 and fnstenv_pos < 8

    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Decode Shikata Ga Nai encoded shellcode using emulation.

        Emulates the decoder stub, then compares memory before/after
        to extract the decoded payload.

        Memory Layout (arbitrary addresses, must not overlap):

            CODE_BASE (0x1000)     ┌─────────────────────┐
                                   │ Shellcode (1MB)     │
            STACK_BASE (0x200000)  ├─────────────────────┤
                                   │ Stack (64KB)        │
                                   │ - Grows downward    │
                                   │ - RSP points here   │
                                   │ - +0x2000 offset    │
                                   │   reserves space    │
            HEAP_BASE (0x300000)   ├─────────────────────┤
                                   │ Heap (1MB)          │
                                   │ - RSV/RDI point     │
                                   │   to data buffers   │
                                   └─────────────────────┘

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded data or error
        """
        try:
            uc = self.uc if self.uc else self.setup_emulator()

            uc.mem_map(self.CODE_BASE, self.MEMORY_SIZE)
            uc.mem_write(self.CODE_BASE, shellcode)
            uc.mem_map(self.STACK_BASE, self.STACK_SIZE)
            uc.mem_map(self.HEAP_BASE, self.MEMORY_SIZE)

            # RSP and RBP are set to STACK_BASE + 0x2000 (8192 bytes).
            # The +0x2000 offset reserves space for:
            #   - Return addresses pushed by CALL instructions
            #   - Local variables the decoder stub might use
            #   - Alignment padding (stack typically needs 16-byte alignment)
            # Without this offset, RSP would be at the bottom of the stack
            # region, and any PUSH operations would access unmapped memory.
            uc.reg_write(x86_const.UC_X86_REG_RSP, self.STACK_BASE + 0x2000)
            uc.reg_write(x86_const.UC_X86_REG_RBP, self.STACK_BASE + 0x2000)

            # RSI (Source Index) and RDI (Destination Index) point to heap.
            # These are used by string/buffer operations (MOVS, STOS, etc.)
            # which copy data from source to destination. The decoder stub
            # may use these to move the decoded payload to a buffer.
            uc.reg_write(x86_const.UC_X86_REG_RSI, self.HEAP_BASE)
            uc.reg_write(x86_const.UC_X86_REG_RDI, self.HEAP_BASE)

            # RCX (Counter Register) is set to 0x7F (127 decimal).
            # Shikata Ga Nai decoder loops typically iterate ~127 times,
            # decoding one dword (4 bytes) per iteration. This value is
            # a common heuristic - the actual loop count is encoded in the
            # shellcode itself, but starting with a reasonable default
            # allows emulation to proceed far enough to decode the payload.
            uc.reg_write(x86_const.UC_X86_REG_RCX, 0x7F)

            memory_writes = []

            def hook_mem_write(emu, access, address, size):
                # Capture memory writes to track the decoded payload.
                # The decoder writes decoded bytes to memory locations.
                # We capture these writes to extract the final payload.
                if access == 4:
                    try:
                        data = emu.mem_read(address, size)
                        memory_writes.append((address, bytes(data)))
                    except Exception:
                        pass

            uc.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)

            # Snapshot memory state BEFORE emulation runs.
            # The decoder will modify this memory as it decodes.
            before_decode = bytearray(uc.mem_read(self.CODE_BASE, len(shellcode)))

            try:
                uc.emu_start(
                    self.CODE_BASE,
                    self.CODE_BASE + len(shellcode),
                    timeout=60000,
                    count=100000,
                )
            except Exception:
                pass

            # Snapshot memory state AFTER emulation.
            # If decoding succeeded, 'after_decode' will differ from 'before_decode'.
            after_decode = bytearray(uc.mem_read(self.CODE_BASE, len(shellcode)))

            # Compare before/after snapshots to extract decoded payload.
            # The decoder XORs each byte with a rolling key, modifying memory in-place.
            decoded_data = None
            if before_decode != after_decode:
                decoded_data = bytes(after_decode)
            elif memory_writes:
                decoded_data = memory_writes[-1][1]

            return DecoderResult(
                success=decoded_data is not None and decoded_data != shellcode,
                decoded_data=decoded_data,
                decoder_name=self.name,
                metadata={
                    "encoder_type": "shikata_ga_nai",
                    "detection": "fnstenv_getpc",
                    "decoding_method": "emulation",
                },
            )

        except Exception as e:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message=str(e),
            )
