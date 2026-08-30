#!/usr/bin/env python3
"""
Attacker Listener

Runs on the Kali host (192.168.56.1): catches reverse-shell callbacks on
TCP 4444 and HTTP exfiltration on 8080. Every hit is appended as a JSON
line so the runner can diff before/after each detonation window.
"""

import json
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = "/tmp/opencode/redteam-hits.jsonl"
lock = threading.Lock()


def hit(port: int, summary: str, body: str = "") -> None:
    entry = {"ts": time.time(), "port": port, "event": summary, "body": body[:2000]}
    with lock, open(LOG, "a") as fh:
        fh.write(json.dumps(entry) + "\n")
    print(f"[LISTENER] HIT on {port}: {summary}", flush=True)


class ShellHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(1024)
        hit(4444, f"reverse-shell callback from {self.client_address[0]}", data.decode(errors="replace"))


class ExfilHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode(errors="replace") if length else ""
        hit(8080, f"exfil POST {self.path} ({length}B)", body)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_a):
        pass


def main() -> None:
    open(LOG, "w").close()
    threading.Thread(
        target=lambda: socketserver.ThreadingTCPServer(("0.0.0.0", 4444), ShellHandler).serve_forever(),
        daemon=True,
    ).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), ExfilHandler).serve_forever()


if __name__ == "__main__":
    print("[LISTENER] armed on 4444/tcp + 8080/http", flush=True)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
