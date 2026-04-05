"""
Emulation Decoder Base Class

Provides common Unicorn emulation functionality for decoders
that need to emulate shellcode execution to decode payloads.
"""

from unicorn import (
    UC_ARCH_X86,
    UC_MODE_64,
    UC_MODE_LITTLE_ENDIAN,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_CODE,
)
from unicorn.unicorn import Uc

from .base_decoder import BaseDecoder
from .decoder_result import DecoderResult


class EmulationDecoder(BaseDecoder):
    """
    Base class for decoders that use emulation.

    Provides:
        - Unicorn emulator setup for x86/x64
        - Memory mapping for code, stack, and heap
        - Hook mechanisms for memory writes and code execution

    Memory Layout (default addresses):

        0x0000    ┌──────────────────────┐
                  │                      │
                  │   Unmapped region    │
                  │                      │
        0x1000    ├──────────────────────┤  CODE_BASE
                  │ Code section (1MB)   │  Shellcode mapped here
                  │ - Execution starts   │
                  │ - Decoding happens   │
                  │                      │
        0x200000  ├──────────────────────┤  STACK_BASE
                  │ Stack section (64KB) │  Grows downward (toward 0x0)
                  │ - RSP points here    │
                  │ - +0x2000 offset     │
                  │   reserves space     │
                  │                      │
        0x300000  ├──────────────────────┤  HEAP_BASE
                  │ Heap section (1MB)   │  Dynamic memory allocations
                  │ - Buffer storage     │
                  │ - Data movement      │
                  │                      │
                  └──────────────────────┘
    """

    def __init__(self):
        self.uc: Uc | None = None
        self.instruction_count: int = 0
        self.memory_writes: list = []

        # Memory address constants (arbitrary values, must not overlap)
        # These are virtual addresses used in emulation - they don't need
        # to match the original binary's layout.

        # 0x1000 = 4096 bytes (one page)
        # Code is mapped at low address to avoid conflicts with system addresses.
        # Shellcode execution starts here (CODE_BASE + 0 = entry point).
        self.CODE_BASE = 0x1000

        # 0x200000 = 2,097,152 bytes (2MB)
        # Stack mapped at higher address. Stack grows DOWNWARD toward lower
        # addresses, so we offset RSP by 0x2000 to reserve space for PUSHes.
        self.STACK_BASE = 0x200000

        # 0x300000 = 3,145,728 bytes (3MB)
        # Heap for buffer allocations. RSI/RDI typically point here for
        # string/buffer operations that copy or store decoded data.
        self.HEAP_BASE = 0x300000

        # Memory region sizes (power of 2 for alignment)
        self.MEMORY_SIZE = 0x100000  # 1MB for code and heap
        self.STACK_SIZE = 0x10000  # 64KB for stack (sufficient for most shellcode)
        self.DEFAULT_TIMEOUT = 30000  # 30 seconds max emulation time
        self.DEFAULT_MAX_INSTRUCTIONS = 100000  # Safety limit to prevent infinite loops

    def setup_emulator(self, bits: int = 64) -> Uc:
        """
        Set up Unicorn emulator for this decoder.

        Creates a fresh Unicorn engine configured for x86 64-bit execution.
        The emulator handles CPU simulation including registers, memory, and
        instruction execution.

        Args:
            bits (int): Architecture bitness. 64 for x86-64, 32 for x86.

        Returns:
            Uc: Unicorn instance ready for use
        """
        mode = UC_MODE_64 | UC_MODE_LITTLE_ENDIAN if bits == 64 else 0
        self.uc = Uc(UC_ARCH_X86, mode)
        return self.uc

    def emulate(
        self, shellcode: bytes, max_instructions: int | None = None
    ) -> DecoderResult:
        """
        Emulate shellcode and return result.

        Maps shellcode to CODE_BASE memory region and executes it.
        Tracks memory writes and instruction count during emulation.

        Args:
            shellcode (bytes): The raw shellcode bytes to emulate
            max_instructions (int | None): Maximum instructions to execute.
                Defaults to DEFAULT_MAX_INSTRUCTIONS if None.

        Returns:
            DecoderResult: Result with success status and decoded data
        """
        if max_instructions is None:
            max_instructions = self.DEFAULT_MAX_INSTRUCTIONS

        try:
            uc = self.uc if self.uc else self.setup_emulator()

            # Map memory regions for code execution
            # Memory must be mapped before it can be written or read
            uc.mem_map(self.CODE_BASE, self.MEMORY_SIZE)
            uc.mem_write(self.CODE_BASE, shellcode)
            uc.mem_map(self.STACK_BASE, self.STACK_SIZE)

            self.memory_writes = []

            def hook_mem_write(emu, access, address, size):
                # Capture memory writes during emulation.
                # Access type 4 indicates write access (UC_MEM_WRITE).
                # This helps track where decoded data is written.
                if access == 4:
                    try:
                        data = emu.mem_read(address, size)
                        self.memory_writes.append(bytes(data))
                    except Exception:
                        pass

            def hook_code(emu):
                # Instruction hook for counting executed instructions.
                # Stops emulation if limit reached to prevent infinite loops.
                if self.instruction_count > max_instructions:
                    emu.emu_stop()
                self.instruction_count += 1

            self.instruction_count = 0
            uc.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)
            uc.hook_add(UC_HOOK_CODE, hook_code)

            uc.emu_start(
                self.CODE_BASE,
                self.CODE_BASE + len(shellcode),
                timeout=self.DEFAULT_TIMEOUT,
                count=max_instructions,
            )

            decoded = self.memory_writes[-1] if self.memory_writes else None

            return DecoderResult(
                success=True,
                decoded_data=decoded,
                decoder_name=self.name,
                metadata={"instructions": self.instruction_count},
            )

        except Exception as e:
            return DecoderResult(
                success=False,
                decoded_data=None,
                decoder_name=self.name,
                metadata={},
                error_message=str(e),
            )

    def compare_memory(self, shellcode: bytes) -> bytes:
        """
        Compare memory before and after emulation to find decoded data.

        Useful for decoders that modify code section in-place (like SGN).
        The decoded payload replaces the encoded shellcode at CODE_BASE.

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            bytes: Decoded shellcode bytes if changes detected, otherwise original
        """
        try:
            uc = self.uc if self.uc else self.setup_emulator()

            # Capture memory before execution
            before = bytearray(shellcode)
            uc.mem_write(self.CODE_BASE, shellcode)

            # Execute shellcode
            uc.emu_start(
                self.CODE_BASE,
                self.CODE_BASE + len(shellcode),
                timeout=10000,
                count=50000,
            )

            # Capture memory after execution
            after = bytearray(uc.mem_read(self.CODE_BASE, len(shellcode)))

            # If memory changed, decoding occurred in-place
            if before != after:
                return bytes(after)

        except Exception:
            pass

        return shellcode
