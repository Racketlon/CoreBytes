"""
CoreBytes Constants Module
"""

# One mebibyte, used to turn a "memory in MB" setting into bytes.
MIB = 1024 * 1024

# Unicorn emulator memory layout (fixed structural addresses).
# These are implementation defaults; changing them requires ensuring shellcode
# offsets still behave as expected.
#
#     0x0000    +------------------------+
#               |     Unmapped region    |
#     0x1000    +------------------------+ CODE_BASE
#               | Code section (1MB)     | Shellcode mapped here; execution
#               |                        | starts and decoding happens
#     0x200000  +------------------------+ STACK_BASE
#               | Stack section (64KB)   | Grows downward (toward 0x0)
#     0x300000  +------------------------+ HEAP_BASE
#               | Heap section (1MB)     | Dynamic memory allocations
#
# The addresses were chosen for compatibility with real shellcode:
# - CODE_BASE  = 0x1000    Standard address for shellcode that jumps to
#                          itself; unlikely to collide with decoder state.
# - STACK_BASE = 0x200000  Far from code to avoid overlap; per UNICORN_STACK_SIZE.
# - HEAP_BASE  = 0x300000  Extra writable region for shellcode that allocates
#                          buffers via hardcoded offsets.
# - The initial ESP/RSP is STACK_BASE + 0x2000: 8 KB of stack room to grow
#   downward before any push runs into unmapped memory.
UNICORN_CODE_BASE = 0x1000
UNICORN_STACK_BASE = 0x200000
UNICORN_HEAP_BASE = 0x300000
UNICORN_MEMORY_SIZE = 0x100000
UNICORN_STACK_SIZE = 0x10000

# File hashing defaults.
HASHING_MD5_BLOCK_SIZE = 4096
