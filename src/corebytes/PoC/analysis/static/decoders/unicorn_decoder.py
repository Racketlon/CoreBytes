from typing import List, Tuple

from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_MODE_LITTLE_ENDIAN,
    x86_const,
)
from unicorn.unicorn import Uc, UcError

from corebytes.analysis.static.decoders.base_decoder import BaseDecoder
from corebytes.analysis.static.decoders.decoder_result import DecoderResult


class UnicornDecoder(BaseDecoder):
    """
    Generic emulation decoder using the Unicorn CPU emulator.

    How it works:
    1. Load the shellcode bytes into Unicorn's virtual memory at CODE_BASE (0x1000).
    2. Set up a stack, heap, and initial register state (ESP, EBP, ESI, etc.)
       so the decoder stub has a plausible environment to run in.
    3. Hook EVERY memory write (UC_HOOK_MEM_WRITE). Polymorphic decoders
       decrypt the payload by writing decoded bytes somewhere in memory.
       We capture those writes.
    4. Also compare the CODE_BASE region before and after — many self-
       modifying decoders decode "in place" (overwrite the stub with the
       real shellcode). If the code region changed, we grab the new content.
    5. Hook UC_HOOK_CODE to enforce a max instruction count, preventing
       accidental infinite loops.

    detect() always returns False:
    Unlike MathDecoder or FormatDecoder, this decoder cannot cheaply
    decide whether emulation will work. It must _run_ the code to find
    out. So detect() is a no-op; the decoder_analyzer invokes decode()
    explicitly only when high_entropy or yara_matched flags are set.

    Why specific memory addresses:
    - CODE_BASE  = 0x1000           Standard address used by shellcode that
                                    jumps to itself; unlikely to collide with
                                    decoder addresses.
    - STACK_BASE = 0x200000         Far from code to avoid overlap; 64 KB stack.
    - HEAP_BASE  = 0x300000         Additional writable region for shellcode
                                    that allocates buffers via hardcoded offsets.
    - ESP/RSP    = base + 0x2000    Give the stack some room to grow (8 KB down
                                    from the initial SP before hitting unmapped
                                    memory).
    """

    def __init__(self):
        self.name = "unicorn_decoder"
        self.description = "Generic emulation decoder for self-modifying shellcode"
        # Memory layout (see class docstring for rationale)
        self.CODE_BASE = 0x1000  # Where shellcode is loaded and executed
        self.STACK_BASE = 0x200000  # Virtual stack region (far from code)
        self.HEAP_BASE = 0x300000  # Scratch/extra region for decoders that
        # allocate temporary buffers
        self.MEMORY_SIZE = 0x100000  # 1 MB per mapped region
        self.STACK_SIZE = 0x10000  # 64 KB for the stack (enough for most stubs)
        # Safety limits
        self.TIMEOUT = 30000  # Max emulation time in ms (30 seconds)
        self.MAX_INSTRUCTIONS = 200000  # Max x86 instructions before forced stop

    def detect(self, shellcode: bytes) -> bool:
        return False

    def _emulate(
        self, shellcode: bytes, bits: int
    ) -> Tuple[bool, List[Tuple[int, bytes]]]:
        """
        Run shellcode in Unicorn for a given bitness (32 or 64).

        Returns a tuple:
            (changed, written_memory, code_after)
        where:
            changed         = True if any memory was written OR code region changed
            written_memory  = list of (address, bytes) from MEM_WRITE hooks
            code_after     = bytes of the CODE_BASE region after emulation
                              (None if unchanged)
        """
        mode = (
            UC_MODE_64 | UC_MODE_LITTLE_ENDIAN
            if bits == 64
            else UC_MODE_32 | UC_MODE_LITTLE_ENDIAN
        )
        uc = Uc(UC_ARCH_X86, mode)
        written: List[Tuple[int, bytes]] = []
        instruction_count = 0

        # Map and populate memory regions
        uc.mem_map(self.CODE_BASE, self.MEMORY_SIZE)
        uc.mem_write(self.CODE_BASE, shellcode)
        uc.mem_map(self.STACK_BASE, self.STACK_SIZE)
        uc.mem_map(self.HEAP_BASE, self.MEMORY_SIZE)

        # Set up initial register state.
        # Many decoder stubs assume registers are zero or point to valid
        # writable memory. Specifically:
        #   ESI/EDI = HEAP_BASE   Some decoders use string ops (lodsb/stosb)
        #   ECX     = 0x100       Initial counter for loop-based decoders
        #   EDX/EAX = 0           Clean slate
        #   ESP/RSP = STACK_BASE  Decoders using push/pop or call instructions
        #            + 0x2000      need a valid stack. 0x2000 into the region
        #                          gives room for ~2048 push operations.
        if bits == 64:
            uc.reg_write(x86_const.UC_X86_REG_RSP, self.STACK_BASE + 0x2000)
            uc.reg_write(x86_const.UC_X86_REG_RBP, self.STACK_BASE + 0x2000)
            uc.reg_write(x86_const.UC_X86_REG_RSI, self.HEAP_BASE)
            uc.reg_write(x86_const.UC_X86_REG_RDI, self.HEAP_BASE)
            uc.reg_write(x86_const.UC_X86_REG_RCX, 0x100)
            uc.reg_write(x86_const.UC_X86_REG_RAX, 0x00)
            uc.reg_write(x86_const.UC_X86_REG_RDX, 0x00)
        else:
            uc.reg_write(x86_const.UC_X86_REG_ESP, self.STACK_BASE + 0x2000)
            uc.reg_write(x86_const.UC_X86_REG_EBP, self.STACK_BASE + 0x2000)
            uc.reg_write(x86_const.UC_X86_REG_ESI, self.HEAP_BASE)
            uc.reg_write(x86_const.UC_X86_REG_EDI, self.HEAP_BASE)
            uc.reg_write(x86_const.UC_X86_REG_ECX, 0x100)
            uc.reg_write(x86_const.UC_X86_REG_EAX, 0x00)
            uc.reg_write(x86_const.UC_X86_REG_EDX, 0x00)

        # Hook: capture every memory write.
        # Polymorphic decoders decrypt the payload by writing decoded bytes
        # somewhere in memory. By recording ALL writes we can collect the
        # full decoded payload regardless of target address.
        def hook_mem_write(emu, access, address, size, value, user_data):
            nonlocal written
            data = emu.mem_read(address, size)
            written.append((address, bytes(data)))

        # Hook: count instructions and stop if we exceed the limit.
        # Some decoder stubs can loop millions of times or enter infinite
        # loops if register state isn't exactly right. This prevents hangs.
        def hook_code(emu, address, size, user_data):
            nonlocal instruction_count
            instruction_count += 1
            if instruction_count > self.MAX_INSTRUCTIONS:
                emu.emu_stop()

        # Snapshot the code region before execution
        before_code = bytearray(uc.mem_read(self.CODE_BASE, len(shellcode)))

        uc.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)
        uc.hook_add(UC_HOOK_CODE, hook_code)

        # Run from CODE_BASE to CODE_BASE + len(shellcode).
        # Unicorn stops automatically when EIP leaves this range,
        # which catches decoders that jmp/call to a decoded payload
        # located beyond the original stub. The timeout and count
        # parameters provide additional safety.
        try:
            uc.emu_start(
                self.CODE_BASE,
                self.CODE_BASE + len(shellcode),
                timeout=self.TIMEOUT,
                count=self.MAX_INSTRUCTIONS,
            )
        except UcError:
            # UcError is expected: unhandled instructions, invalid
            # memory access, etc. We still capture whatever we got.
            pass
        except Exception:
            pass

        # Check if the decoder modified itself in-place
        after_code = bytearray(uc.mem_read(self.CODE_BASE, len(shellcode)))
        code_changed = before_code != after_code

        return (
            code_changed or len(written) > 0,
            written,
            bytes(after_code) if code_changed else None,
        )

    def _try_emulate(self, shellcode: bytes) -> DecoderResult:
        """
        Try emulation in both 32-bit and 64-bit modes.

        Why try both?
        We don't always know the target architecture of the shellcode.
        Raw shellcode (without a PE container) has no metadata. We try
        32-bit first (most common for Windows shellcode) and fall back
        to 64-bit. If neither produces memory changes, emulation failed.

        The decoded payload is assembled from:
        1. Memory writes (hook_mem_write) — captures data written to
           any address during emulation (typically the decoded payload).
        2. Modified CODE_BASE region — captures in-place self-decryption.

        We prefer memory writes over code changes when both are available,
        because code changes are the code-region AFTER the stub has run,
        which may still contain leftover decoder artifact bytes.
        """
        for bits in [32, 64]:
            try:
                changed, written, code_after = self._emulate(shellcode, bits)
                if not changed:
                    continue

                decoded = None
                metadata = {"bits": bits, "writes": len(written)}

                # Assemble decoded data from captured memory writes.
                # Sort by address so writes form a contiguous stream.
                if written:
                    written.sort(key=lambda x: x[0])
                    if len(written) == 1:
                        decoded = written[0][1]
                    else:
                        combined = bytearray()
                        for addr, data in written:
                            combined.extend(data)
                        decoded = bytes(combined)

                # If the code region changed in-place, use that instead
                if code_after and code_after != shellcode:
                    decoded = code_after

                if decoded and len(decoded) > 0:
                    return DecoderResult(
                        success=True,
                        decoded_data=decoded,
                        decoder_name=self.name,
                        metadata=metadata,
                    )
            except Exception:
                continue

        return DecoderResult(
            success=False,
            decoded_data=None,
            decoder_name=self.name,
            metadata={"tried_bits": [32, 64]},
            error_message="Emulation did not produce any memory changes",
        )

    def decode(self, shellcode: bytes) -> DecoderResult:
        return self._try_emulate(shellcode)
