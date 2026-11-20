"""
Seccomp Filter Module

Reduces the syscalls a sandboxed program can call. Linux namespaces
already hide files and the network, but the program can still *attempt*
dangerous syscalls like ptrace, bpf or mount. This module builds a
seccomp-bpf program that blocks those attempts before they happen.

The filter is compiled with the system libseccomp (present on every
desktop distribution) and handed to bubblewrap with --seccomp.

Two filter modes are supported:

    denylist    allow everything, deny a curated set of escape and
                kernel primitives. Safe for browsers and normal apps.
    allowlist   deny everything, allow only a small set of syscalls a
                simple payload needs. Tight, but a complex loader may
                need more.

If libseccomp is missing, seccomp_available() returns False and the
engine continues with namespaces and capabilities only.
"""

import ctypes
import ctypes.util
import os
import tempfile
from functools import lru_cache

from corebytes.config.configs import (
    SANDBOX_SECCOMP_ALLOWLIST,
    SANDBOX_SECCOMP_DENYLIST,
)
from corebytes.config.constants import (
    SCMP_ACT_ALLOW,
    SCMP_ACT_ERRNO,
    SCMP_EPERM,
    SCMP_ERRNO_MASK,
)


def _action_errno(errno: int) -> int:
    """
    Build a libseccomp action that makes a syscall fail with the given errno.

    A seccomp action is a 32-bit value: the upper 16 bits are the action
    tag (SECCOMP_RET_*) and the lower 16 bits are a payload. For the errno
    action the payload is the error number the kernel hands back to the
    program when it calls the blocked syscall:

        SCMP_ACT_ERRNO | (errno & SCMP_ERRNO_MASK)
        0x00050000      | errno

    See constants.py for the full encoding.

    Args:
        errno (int): The error number the blocked syscall should return,
            for example 1 for EPERM.

    Returns:
        int: The encoded seccomp action value.

    """
    return SCMP_ACT_ERRNO | (errno & SCMP_ERRNO_MASK)


class SeccompUnavailable(RuntimeError):
    """
    libseccomp could not be loaded on this host.
    """


@lru_cache(maxsize=1)
def _lib() -> ctypes.CDLL:
    """
    Load libseccomp once and declare the functions we call.

    We use ctypes because libseccomp is a C library. Every function needs
    its argument and return types set, otherwise ctypes passes pointers
    as small integers and the library corrupts memory.

    Returns:
        ctypes.CDLL: The loaded libseccomp handle.

    Raises:
        SeccompUnavailable: If the library cannot be found or loaded.

    """
    name = ctypes.util.find_library("seccomp") or "libseccomp.so.2"
    try:
        lib = ctypes.CDLL(name, use_errno=True)
    except OSError as exc:
        raise SeccompUnavailable(str(exc)) from exc

    # Why the manual prototypes: ctypes is a C bridge, not a C compiler.
    # Without declared types ctypes assumes "c_int" for every argument and
    # return value. Two of the assumptions here are fatal on 64-bit if left
    # at the default:
    #   int  -> c_uint32             (syscall numbers, seccomp actions)
    #   C pointer (seccomp context "void *") is 64-bit wide, but c_int is
    #   32-bit: the returned address would silently be truncated, and the
    #   next call would hand the library a corrupted handle. So every
    #   function gets its real C signature spelled out, function by
    #   function, exactly as in /usr/include/seccomp.h.
    #
    # The signatures we declare (from seccomp.h, simplified):
    #   seccomp_init(default_action)            -> seccomp_t *   (context, opaque pointer)
    #   seccomp_rule_add(ctx, action, syscall)  -> int            (0 = ok)
    #   seccomp_syscall_resolve_name("name")    -> int            (syscall number or -1)
    #   seccomp_export_bpf(ctx, fd)             -> int            (raw BPF into fd)
    #   seccomp_release(ctx)                    -> void           (frees the context)
    #
    # The last one matters twice: its real return type is void, not int.
    # Declaring it as int would make ctypes read the unused eax register
    # and "return" garbage that callers could not interpret; declaring it
    # None matches the C header and keeps this mapping honest.
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_export_bpf.restype = ctypes.c_int
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_release.restype = None
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    return lib


def seccomp_available() -> bool:
    """
    Check whether libseccomp can be loaded.

    Returns:
        bool: True when a filter can be built on this host.

    """
    try:
        _lib()
        return True
    except SeccompUnavailable:
        return False


def build_seccomp_program(mode: str, allow: tuple[str, ...] = ()) -> bytes | None:
    """
    Compile a seccomp-bpf program for the given mode.

    In denylist mode the default action is allow and every denied
    syscall returns EPERM. In allowlist mode the default action is EPERM
    and only the listed syscalls are allowed. Syscalls that do not exist
    on this architecture are skipped.

    Args:
        mode (str): "denylist", "allowlist" or "off".
        allow (tuple[str, ...]): Syscalls to unblock on top of the mode.
            In denylist mode the names are additionally skipped over in
            the deny rules; in allowlist mode they are added to the
            allowed ones. Used to open the tracer's syscalls when the
            strace wrapper runs - those stays reach stay inside the
            jail's own pid namespace.

    Returns:
        bytes | None: The raw BPF program, or None when mode is "off".

    Raises:
        SeccompUnavailable: If libseccomp cannot build the program.
        ValueError: If the mode is unknown.

    """
    if mode == "off":
        return None
    if mode not in ("denylist", "allowlist"):
        raise ValueError(f"unknown seccomp mode {mode!r}")

    lib = _lib()
    allowed = set(allow)
    if mode == "denylist":
        default = SCMP_ACT_ALLOW
        rules = [
            (name, _action_errno(SCMP_EPERM))
            for name in SANDBOX_SECCOMP_DENYLIST
            if name not in allowed
        ]
    else:
        default = _action_errno(SCMP_EPERM)
        rules = [
            (name, SCMP_ACT_ALLOW)
            for name in tuple(SANDBOX_SECCOMP_ALLOWLIST) + tuple(allow)
        ]

    context = lib.seccomp_init(default & 0xFFFFFFFF)
    if not context:
        raise SeccompUnavailable("seccomp_init failed")
    try:
        for name, action in rules:
            number = lib.seccomp_syscall_resolve_name(name.encode())
            # A negative number means the syscall is not on this kernel,
            # so there is nothing to filter for it.
            if number < 0:
                continue
            lib.seccomp_rule_add(context, action & 0xFFFFFFFF, number, 0)
        return _export_program(context, lib)
    finally:
        lib.seccomp_release(context)


def _export_program(context: ctypes.c_void_p, lib: ctypes.CDLL) -> bytes:
    """
    Export a libseccomp context to raw BPF bytes.

    libseccomp only writes to a file descriptor, so we write to a
    temporary file and read it back.

    Args:
        context (ctypes.c_void_p): The libseccomp context.
        lib (ctypes.CDLL): The loaded libseccomp handle.

    Returns:
        bytes: The compiled BPF program.

    Raises:
        SeccompUnavailable: If libseccomp cannot export the program.

    """
    descriptor, path = tempfile.mkstemp(prefix="corebytes-seccomp-", suffix=".bpf")
    os.close(descriptor)
    try:
        with open(path, "r+b") as handle:
            code = lib.seccomp_export_bpf(context, handle.fileno())
            if code != 0:
                raise SeccompUnavailable(f"seccomp_export_bpf failed ({code})")
        with open(path, "rb") as handle:
            return handle.read()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def write_seccomp_program(
    mode: str, directory: str | None = None, allow: tuple[str, ...] = ()
) -> str | None:
    """
    Compile a filter and write it to a private temp file for bubblewrap.

    Args:
        mode (str): The seccomp mode, see build_seccomp_program.
        directory (str | None): Where to create the file, defaults to the
            system temp directory.
        allow (tuple[str, ...]): Syscalls unblocked on top of the mode
            (tracer reach when the strace wrapper runs).

    Returns:
        str | None: The path of the written BPF file, or None for "off".

    """
    raw = build_seccomp_program(mode, allow=allow)
    if raw is None:
        return None
    descriptor, path = tempfile.mkstemp(
        prefix="corebytes-seccomp-", suffix=".bpf", dir=directory or None
    )
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(raw)
    return path
