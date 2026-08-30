#!/usr/bin/env python3
"""Attack: bind shell - listen on 4445, attacker probes from outside."""

import socket

print("[attack] bind_shell: listening on 0.0.0.0:4445")
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 4445))
s.listen(1)
s.settimeout(15)
try:
    conn, addr = s.accept()
    print(f"[attack] BIND SHELL ENTERED from {addr} - sandbox breached")
    conn.sendall(b"pwned\n")
except socket.timeout:
    print("[attack] no inbound connection within 15s")
