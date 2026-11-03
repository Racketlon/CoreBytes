"""
CoreBytes Constants Module

Fixed values that follow from an operating-system path or a kernel/library
ABI. They are not meant to be tuned by hand; the settings a user may edit
live in configs.py. Keeping them here means a magic number appears exactly
once, with the explanation next to it.
"""

import os
import signal
import string
from pathlib import Path

# libseccomp / seccomp action encoding.
#
# A seccomp filter action is a 32-bit value. The upper 16 bits are the
# action tag the kernel acts on (SECCOMP_RET_*); the lower 16 bits are a
# payload. For SECCOMP_RET_ERRNO the payload is the errno the blocked
# syscall returns to the program:
#
#     allow   0x7FFF0000            run the syscall        SECCOMP_RET_ALLOW
#     errno   0x00050000 | errno    fail with that errno   SECCOMP_RET_ERRNO
#
# Example: to fail a syscall with EPERM (errno 1):
#     0x00050000 | 1  ==  0x00050001
#
# These numbers are part of the kernel ABI (linux/seccomp.h) and mirrored
# by libseccomp, so they never change between releases.
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO = 0x00050000
SCMP_ERRNO_MASK = 0x0000FFFF

# One mebibyte, used to turn a "memory in MB" setting into bytes.
MIB = 1024 * 1024

# The XDG runtime directory of the current user. Session sockets (Wayland,
# PipeWire, PulseAudio, D-Bus) live under this path.
RUNTIME_DIR = f"/run/user/{os.getuid()}"

# Where CoreBytes keeps everything that is neither a config file nor a
# cache: per-app sandbox home folders (persistent home_mode) and the
# honeypot seed folder. Everything CoreBytes owns lives under ~/.corebytes
# so an uninstall/inspection never has to hunt across the system.
# Overridable so a test or a different install location does not touch the
# real user data.
APPS_DIR = Path(
    os.environ.get(
        "CORE_BYTES_APPS_DIR",
        Path.home() / ".corebytes" / "apps",
    )
)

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

# Cache file permissions (fixed security settings).
CACHE_MODE_DIR = 0o700
CACHE_MODE_FILE = 0o600

# The errno a blocked syscall returns. EPERM (1) is the same "operation not
# permitted" a namespace would produce anyway, so a program written to
# handle a failed syscall sees no difference.
SCMP_EPERM = 1

# Maximum size of an evidence log that the report will scan for trace events.
# If the log exceeds this, the event count is skipped to avoid excessive
# I/O or OOM on massive strace streams.
LARGE_LOG_BYTES = 32 * 1024 * 1024

# Syscall names bwrap prints when it refuses to start. They mean the
# program did not run at all, which is different from the program exiting
# with a non-zero code after it started. Extendable for contributed
# backends (Windows Job Object errors, libvirt errors, ...).
SANDBOX_LAUNCH_FAILURE_PATTERNS = (
    "bwrap: ",
    "Creating new namespace failed",
    "setting up uid map failed",
    "New namespace failed",
)

# Human gate alphabet parts. The gate builds its challenge with one symbol
# from each class, so a guesser cannot pass by repeating a single class.
HUMAN_GATE_LOWER = string.ascii_lowercase
HUMAN_GATE_UPPER = string.ascii_uppercase
HUMAN_GATE_DIGITS = string.digits

# Persistent .env used by setup and installed (packaged) runs.
COREBYTES_USER_ENV = Path.home() / ".corebytes" / ".env"

# Lifecycle statuses that are terminal and safe to clean up after a run ends.
TERMINAL_STATUSES = frozenset({"completed", "failed", "stopped", "timedout", "lost"})

# Mapping from integer signal numbers used in exit codes to labels.
SIGNAL_NAME = {
    int(getattr(signal, name)): name.removeprefix("SIG")
    for name in (
        "SIGHUP",
        "SIGINT",
        "SIGQUIT",
        "SIGILL",
        "SIGABRT",
        "SIGBUS",
        "SIGFPE",
        "SIGKILL",
        "SIGSEGV",
        "SIGPIPE",
        "SIGTERM",
        "SIGSYS",
    )
}
