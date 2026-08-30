"""
PoC Sandbox Engine

Translates a Policy manifest into backend arguments and executes the
target inside the sandbox. Chooses backend automatically, injects
hardened_malloc when requested and available, enforces timeout kill.

GrapheneOS mapping:
    network = "none"      -> per-app network permission OFF
    fs_write allowlist    -> scoped storage (apps see only their dirs)
    seccomp = "strict"    -> syscall attack surface reduction
    malloc  = "hardened"  -> hardened_malloc injected into the process
"""

from __future__ import annotations

import os
import resource
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console

from PoC.config.configs import (
    BACKEND_PREFERENCE,
    DEFAULT_TIMEOUT_SECONDS,
    backend_available,
    find_hardened_malloc,
)
from PoC.sandbox.policy import Policy
from PoC.sandbox.linux import bwrap_backend, firejail_backend
from PoC.sandbox.linux import apparmor_backend

console = Console()

LAUNCH_FAILURE_PATTERNS = (
    "bwrap: ",
    "firejail: ",
    "Creating new namespace failed",
    "setting up uid map failed",
    "New namespace failed",
)


class SandboxLaunchError(RuntimeError):
    """The sandbox backend failed to start; the target never ran."""


@dataclass(frozen=True)
class RunResult:
    """Outcome of one sandboxed execution."""

    exit_code: int | None
    timed_out: bool
    duration_seconds: float
    backend: str
    killed_by_timeout: bool = False
    output: str = ""


def resolve_backend(policy: Policy) -> str:
    """Pick the first available backend honoring policy.backend."""
    if policy.apparmor:
        # firejail is the only backend that can apply AppArmor profiles
        if backend_available("firejail"):
            return "firejail"
        console.print("[yellow]policy wants AppArmor but firejail missing; "
                      "falling back to best-effort backend[/yellow]")
    if policy.backend == "auto":
        for name in BACKEND_PREFERENCE:
            if backend_available(name):
                return name
        raise RuntimeError("no sandbox backend found (need bwrap or firejail)")
    if not backend_available(policy.backend):
        raise RuntimeError(f"backend {policy.backend!r} not installed")
    return policy.backend


def resolve_preload(policy: Policy) -> str | None:
    """Return LD_PRELOAD target when policy requests hardened_malloc."""
    if policy.malloc != "hardened":
        return None
    lib = find_hardened_malloc()
    if lib is None:
        console.print("[yellow]policy wants hardened_malloc but library not found; continuing with system allocator[/yellow]")
    return lib


def _current_uid_thread_count() -> int:
    """Count threads of the current uid; RLIMIT_NPROC is enforced per-thread."""
    uid = os.getuid()
    count = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            if os.stat(f"/proc/{pid}").st_uid != uid:
                continue
            count += len(os.listdir(f"/proc/{pid}/task"))
        except OSError:
            continue
    return count


def apply_rlimits(policy: Policy, preload_active: bool = False) -> None:
    """Kernel-enforced resource caps applied before exec (both backends).

    RLIMIT_AS is skipped when hardened_malloc is injected: it reserves tens of
    GB of *virtual* address space up front (RSS stays tiny), so an AS cap
    aborts the allocator before main() runs.
    """
    nproc_cap = max(policy.nproc, _current_uid_thread_count() + 100)
    limits = [
        (resource.RLIMIT_CPU, policy.cpu_seconds),
        (resource.RLIMIT_FSIZE, policy.max_file_mb * 1024 * 1024),
        (resource.RLIMIT_NPROC, nproc_cap),
        (resource.RLIMIT_CORE, 0),
    ]
    if not preload_active:
        limits.insert(0, (resource.RLIMIT_AS, policy.memory_mb * 1024 * 1024))
    for res, cap in limits:
        try:
            resource.setrlimit(res, (cap, cap))
        except (ValueError, OSError):
            pass


class Engine:
    """Executes binaries under a Policy using the best available backend."""

    def build_argv(self, policy: Policy, binary: str, argv: list[str]) -> tuple[list[str], str]:
        """Return (full command line, backend name)."""
        policy = policy.expand_paths()
        backend = resolve_backend(policy)
        preload = resolve_preload(policy)
        builders = {
            "bwrap": bwrap_backend.build_argv,
            "firejail": firejail_backend.build_argv,
        }
        cmd = builders[backend](policy, binary, argv, preload)
        return cmd, backend

    def run(self, policy: Policy, binary: str, argv: list[str] | None = None) -> RunResult:
        """Execute binary inside the sandbox and return a RunResult."""
        argv = list(argv or [])
        policy = policy.expand_paths()
        for write_dir in policy.fs_write:
            Path(write_dir).mkdir(parents=True, exist_ok=True)
        cmd, backend = self.build_argv(policy, binary, argv)
        if backend == "firejail":
            Path("~/.local/share/corebytes-poc/home").expanduser() \
                .mkdir(parents=True, exist_ok=True)
        preload_active = resolve_preload(policy) is not None
        if policy.apparmor:
            # AppArmor needs a root-capable launcher to apply the profile;
            # bwrap (unprivileged userns) cannot, so force firejail here.
            if backend == "firejail" and shutil.which("apparmor_parser"):
                from PoC.sandbox.linux.apparmor_backend import profile_name
                cmd.insert(1, f"--apparmor={profile_name(policy)}")
            else:
                console.print("[yellow]policy wants AppArmor but backend "
                              "cannot apply it; continuing without[/yellow]")

        if not shutil.which(binary) and "/" not in binary:
            raise FileNotFoundError(f"binary {binary!r} not on PATH")

        timeout = policy.timeout or DEFAULT_TIMEOUT_SECONDS
        start = time.monotonic()
        captured = ""
        try:
            proc = subprocess.run(cmd, timeout=timeout, check=False,
                                  capture_output=True, text=True,
                                  preexec_fn=lambda: apply_rlimits(policy, preload_active))
            code, timed_out = proc.returncode, False
            captured = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired as exc:
            code, timed_out = -9, True
            out = exc.stdout or b""
            err = exc.stderr or b""
            if isinstance(out, bytes):
                out = out.decode(errors="replace")
            if isinstance(err, bytes):
                err = err.decode(errors="replace")
            captured = (out or "") + (err or "")
        duration = time.monotonic() - start

        if code not in (0, None) and not timed_out and \
                any(p in captured for p in LAUNCH_FAILURE_PATTERNS):
            first = next((l for l in captured.splitlines() if l.strip()), "unknown error")
            raise SandboxLaunchError(f"sandbox failed to start ({backend}): {first}")

        result = RunResult(
            exit_code=code,
            timed_out=timed_out,
            duration_seconds=round(duration, 3),
            backend=backend,
            killed_by_timeout=timed_out,
            output=captured[-4000:],
        )
        return result
