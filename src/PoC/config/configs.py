"""
PoC Configs Module

Central configuration for the sandbox PoC. Mirrors corebytes.config.configs
conventions: all tunables live here.
"""

import shutil
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

POLICY_DIR = Path(__file__).resolve().parents[1] / "policies"

SANDBOX_HOME = Path.home() / ".cache" / "corebytes-poc"

DEFAULT_TIMEOUT_SECONDS = 30

BACKEND_PREFERENCE = ["bwrap", "firejail"]

HARDENED_MALLOC_CANDIDATES = [
    "/usr/lib/libhardened_malloc.so",
    "/usr/lib/x86_64-linux-gnu/libhardened_malloc.so",
    "/usr/local/lib/libhardened_malloc.so",
]

ENV_ALLOWLIST = ["TERM", "PATH", "LANG", "LC_ALL", "HOME", "USER"]


def find_hardened_malloc() -> str | None:
    """Return first existing hardened_malloc library path, else None."""
    for candidate in HARDENED_MALLOC_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    return None


def backend_available(name: str) -> bool:
    """Check whether a sandbox backend binary exists on PATH."""
    return shutil.which(name) is not None
