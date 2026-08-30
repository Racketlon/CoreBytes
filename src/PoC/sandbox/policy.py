"""
PoC Policy Module

Declarative sandbox manifest (the "GrapheneOS-style permission sheet").

A policy is data, not code: one TOML file describes everything an
application is allowed to do. The engine translates it into backend
arguments. Example:

    name = "detonate-offline"
    network = "none"
    fs_write = ["~/.cache/corebytes-poc/sandbox"]
    private_tmp = true
    private_dev = true
    seccomp = "strict"
    malloc = "hardened"
    timeout = 30
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

NETWORK_MODES = ("none", "host")
SECCOMP_MODES = ("off", "strict")
MALLOC_MODES = ("system", "hardened")


class PolicyError(ValueError):
    """Raised when a policy manifest is invalid."""


@dataclass(frozen=True)
class Policy:
    """Immutable permission manifest for one application or sample."""

    name: str
    network: str = "none"
    fs_read: list[str] = field(default_factory=list)
    fs_write: list[str] = field(default_factory=list)
    private_tmp: bool = True
    private_dev: bool = True
    seccomp: str = "strict"
    malloc: str = "system"
    timeout: int = 30
    backend: str = "auto"
    memory_mb: int = 512
    cpu_seconds: int = 10
    max_file_mb: int = 50
    nproc: int = 200
    apparmor: bool = False

    def __post_init__(self) -> None:
        if self.network not in NETWORK_MODES:
            raise PolicyError(f"network must be one of {NETWORK_MODES}, got {self.network!r}")
        if self.seccomp not in SECCOMP_MODES:
            raise PolicyError(f"seccomp must be one of {SECCOMP_MODES}, got {self.seccomp!r}")
        if self.malloc not in MALLOC_MODES:
            raise PolicyError(f"malloc must be one of {MALLOC_MODES}, got {self.malloc!r}")
        if self.backend not in ("auto", "bwrap", "firejail"):
            raise PolicyError(f"unknown backend {self.backend!r}")
        if self.timeout < 0:
            raise PolicyError("timeout must be >= 0")
        for label, value in (("memory_mb", self.memory_mb), ("cpu_seconds", self.cpu_seconds),
                             ("max_file_mb", self.max_file_mb), ("nproc", self.nproc)):
            if value <= 0:
                raise PolicyError(f"{label} must be > 0")

    @classmethod
    def load(cls, path: Path) -> "Policy":
        """Load and validate a TOML policy manifest."""
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
        known = {"name", "network", "fs_read", "fs_write", "private_tmp",
                 "private_dev", "seccomp", "malloc", "timeout", "backend",
                 "memory_mb", "cpu_seconds", "max_file_mb", "nproc", "apparmor"}
        unknown = set(raw) - known
        if unknown:
            raise PolicyError(f"unknown keys in {path.name}: {sorted(unknown)}")
        if "name" not in raw:
            raise PolicyError("policy is missing 'name'")
        for key in ("fs_read", "fs_write"):
            if key in raw and not isinstance(raw[key], list):
                raise PolicyError(f"{key} must be a list of paths")
        return cls(
            name=raw["name"],
            network=raw.get("network", "none"),
            fs_read=[str(p) for p in raw.get("fs_read", [])],
            fs_write=[str(p) for p in raw.get("fs_write", [])],
            private_tmp=raw.get("private_tmp", True),
            private_dev=raw.get("private_dev", True),
            seccomp=raw.get("seccomp", "strict"),
            malloc=raw.get("malloc", "system"),
            timeout=int(raw.get("timeout", 30)),
            backend=raw.get("backend", "auto"),
            memory_mb=int(raw.get("memory_mb", 512)),
            cpu_seconds=int(raw.get("cpu_seconds", 10)),
            max_file_mb=int(raw.get("max_file_mb", 50)),
            nproc=int(raw.get("nproc", 200)),
            apparmor=bool(raw.get("apparmor", False)),
        )

    def expand_paths(self) -> "Policy":
        """Return copy with ~-paths expanded."""
        return Policy(
            name=self.name,
            network=self.network,
            fs_read=[str(Path(p).expanduser()) for p in self.fs_read],
            fs_write=[str(Path(p).expanduser()) for p in self.fs_write],
            private_tmp=self.private_tmp,
            private_dev=self.private_dev,
            seccomp=self.seccomp,
            malloc=self.malloc,
            timeout=self.timeout,
            backend=self.backend,
            memory_mb=self.memory_mb,
            cpu_seconds=self.cpu_seconds,
            max_file_mb=self.max_file_mb,
            nproc=self.nproc,
            apparmor=self.apparmor,
        )
