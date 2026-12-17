"""
Unicorn Decoder Module

Generic emulation decoder using the Unicorn CPU emulator.

How it works:
1. Load the shellcode bytes into Unicorn's virtual memory at CODE_BASE (0x1000).
2. Set up a stack, heap, and initial register state (ESP, EBP, ESI, etc.)
   so the decoder stub has an environment to run in.
3. Hook EVERY memory write (UC_HOOK_MEM_WRITE). Polymorphic decoders
   decrypt the payload by writing decoded bytes somewhere in memory.
   We capture those writes.
4. Also compare the CODE_BASE region before and after — many self-
   modifying decoders decode "in place" (overwrite the stub with the
   real shellcode). If the code region changed, we grab the new content.
5. Hook UC_HOOK_CODE to enforce a max instruction count, preventing
   accidental infinite loops.
"""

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
from corebytes.config.constants import (
    UNICORN_CODE_BASE,
    UNICORN_HEAP_BASE,
    UNICORN_MEMORY_SIZE,
    UNICORN_STACK_BASE,
    UNICORN_STACK_SIZE,
)
from corebytes.config.configs import UNICORN_MAX_INSTRUCTIONS, UNICORN_TIMEOUT_MS


class UnicornDecoder(BaseDecoder):
    """
    Generic emulation decoder for self-modifying shellcode.

    A decoder stub's registers are initialised so the stub has an
    environment to run in (see _emulate); write and code hooks capture
    what the stub produces. The emulated memory layout - CODE_BASE,
    STACK_BASE, HEAP_BASE with section sizes - lives next to the values
    in corebytes.config.constants.

    """

    def __init__(self) -> None:
        self.name = "unicorn_decoder"

        self.CODE_BASE = UNICORN_CODE_BASE
        self.STACK_BASE = UNICORN_STACK_BASE
        self.HEAP_BASE = UNICORN_HEAP_BASE
        self.MEMORY_SIZE = UNICORN_MEMORY_SIZE
        self.STACK_SIZE = UNICORN_STACK_SIZE
        self.TIMEOUT = UNICORN_TIMEOUT_MS
        self.MAX_INSTRUCTIONS = UNICORN_MAX_INSTRUCTIONS

    def _emulate(
        self, shellcode: bytes, bits: int
    ) -> tuple[bool, list[tuple[int, bytes]], bytes | None]:
        """
        Run shellcode in Unicorn for a given architecture (32 or 64).

        Sets up memory regions and initial register state so the decoder stub
        has an execution environment. The register values are chosen
        to support common decoder patterns without crashing:
        - ESI/EDI = HEAP_BASE    Some decoders use string ops (lodsb/stosb)
        - ECX     = 0x100        Initial counter for loop-based decoders
        - EDX/EAX = 0            Clean slate
        - ESP/RSP = STACK_BASE   Decoders using push/pop or call instructions
                     + 0x2000    need a valid stack. 0x2000 into the region
                                 gives room for ~2048 push operations.

        Uses UC_HOOK_MEM_WRITE to capture all memory writes (this is how we
        collect decoded payload bytes). Uses UC_HOOK_CODE to enforce the
        instruction count limit.

        Args:
            shellcode (bytes): The encoded shellcode bytes
            bits (int): Architecture (32 or 64)

        Returns:
            tuple[bool, list[tuple[int, bytes]], bytes | None]:
                (changed, written_memory, code_after)
                changed is True if any memory write or code modification occurred
                written_memory is the list of (address, data) pairs
                code_after is the modified code region, or None if unchanged

        """
        mode = (
            UC_MODE_64 | UC_MODE_LITTLE_ENDIAN
            if bits == 64
            else UC_MODE_32 | UC_MODE_LITTLE_ENDIAN
        )
        uc = Uc(UC_ARCH_X86, mode)
        written: list[tuple[int, bytes]] = []
        instruction_count = 0

        uc.mem_map(self.CODE_BASE, self.MEMORY_SIZE)
        uc.mem_write(self.CODE_BASE, shellcode)
        uc.mem_map(self.STACK_BASE, self.STACK_SIZE)
        uc.mem_map(self.HEAP_BASE, self.MEMORY_SIZE)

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

        def hook_mem_write(emu, access, address, size, value, user_data):
            nonlocal written
            data = emu.mem_read(address, size)
            written.append((address, bytes(data)))

        def hook_code(emu, address, size, user_data):
            nonlocal instruction_count
            instruction_count += 1
            if instruction_count > self.MAX_INSTRUCTIONS:
                emu.emu_stop()

        before_code = uc.mem_read(self.CODE_BASE, len(shellcode))

        uc.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)
        uc.hook_add(UC_HOOK_CODE, hook_code)

        try:
            uc.emu_start(
                self.CODE_BASE,
                self.CODE_BASE + len(shellcode),
                timeout=self.TIMEOUT,
                count=self.MAX_INSTRUCTIONS,
            )
        except UcError:
            pass

        after_code = uc.mem_read(self.CODE_BASE, len(shellcode))
        code_changed = before_code != after_code

        return (
            code_changed or len(written) > 0,
            written,
            bytes(after_code) if code_changed else None,
        )

    def _try_emulate(self, shellcode: bytes) -> DecoderResult:
        """
        Try emulation in both 32-bit and 64-bit modes.

        Why try both? Raw shellcode (without a PE/ELF container) has no
        metadata about its target architecture. We try 32-bit first (most
        common for Windows shellcode) and fall back to 64-bit.

        The decoded payload is assembled from:
        1. Memory writes (hook_mem_write) — captures data written to
           any address during emulation (typically the decoded payload).
        2. Modified CODE_BASE region — captures in-place self-decryption.

        We prefer memory writes over code changes when both are available,
        because code changes are the code-region AFTER the stub has run,
        which may still contain leftover decoder artifact bytes.

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded_data on success, or
                error_message if neither architecture produced output

        """
        for bits in [32, 64]:
            try:
                changed, written, code_after = self._emulate(shellcode, bits)
                if not changed:
                    continue

                decoded = None
                metadata = {"bits": bits, "writes": len(written)}

                if written:
                    written.sort(key=lambda x: x[0])
                    decoded = b"".join(data for _, data in written)

                if decoded is None and code_after and code_after != shellcode:
                    decoded = code_after

                if decoded and len(decoded) > 0:
                    return DecoderResult(
                        success=True,
                        decoded_data=decoded,
                        decoder_name=self.name,
                        metadata=metadata,
                    )
            except UcError:
                continue

        return DecoderResult(
            success=False,
            decoded_data=None,
            decoder_name=self.name,
            metadata={"tried_bits": [32, 64]},
            error_message="Emulation did not produce any memory changes",
        )

    def decode(self, shellcode: bytes) -> DecoderResult:
        """
        Decode shellcode by emulating it in Unicorn.

        The input is capped to what fits in the emulated code region
        (``MEMORY_SIZE`` mapped at ``CODE_BASE``). The analyzer now passes a
        multi-megabyte window so the fast native math decoder can use it, but the
        emulator's code map is 1 MiB; without this cap ``mem_write`` would raise
        and the decoder would silently produce nothing on large sections. A
        decoder stub sits at the start of its payload, so the leading window is
        the right slice to emulate.

        Args:
            shellcode (bytes): The encoded shellcode bytes

        Returns:
            DecoderResult: Result with decoded_data or error

        """
        # Leave CODE_BASE headroom: the region is [CODE_BASE, CODE_BASE+SIZE).
        max_input = self.MEMORY_SIZE - self.CODE_BASE
        if len(shellcode) > max_input:
            shellcode = shellcode[:max_input]
        return self._try_emulate(shellcode)
