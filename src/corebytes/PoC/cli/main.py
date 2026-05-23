#!/usr/bin/env python3
"""
CoreBytes CLI Main

Provides a live progress indicator so the user always knows which
analysis phase is currently running:
  [*] Checking OS compatibility...
  [+] Checking OS compatibility... OK
  [*] Querying VirusTotal...
  [*] Static analysis: scanning sections (2/4)...
  ...

No external dependencies — uses \r carriage-return for in-place updates.
"""

import argparse
import sys
import time
from itertools import cycle
from pathlib import Path
from threading import Thread
from typing import List, Optional

from corebytes.PoC.ai.ai import AI
from corebytes.PoC.core.engine import Engine


class Spinner:
    """
    A simple CLI spinner that runs on a background thread.

    Usage:
        spinner = Spinner("Processing")
        spinner.start()
        # ... do work ...
        spinner.stop("OK")

    When stopped, the final line reads:
        [+] Processing... OK
    """

    def __init__(self, message: str = ""):
        self._message = message
        self._running = False
        self._thread: Optional[Thread] = None
        self._chars = cycle(r"-\|/")

    def _spin(self):
        while self._running:
            char = next(self._chars)
            sys.stdout.write(f"\r\x1b[33m[*]\x1b[0m {self._message} {char}")
            sys.stdout.flush()
            time.sleep(0.1)

    def start(self, message: Optional[str] = None):
        if message is not None:
            self._message = message
        self._running = True
        self._thread = Thread(target=self._spin, daemon=True)
        self._thread.start()

    def stop(self, status: str = "OK"):
        self._running = False
        if self._thread:
            self._thread.join(timeout=0.3)
        if status == "OK":
            color, icon = "\x1b[32m", "[+]"
        elif status.startswith("!"):
            color, icon = "\x1b[33m", "[!]"
        else:
            color, icon = "\x1b[36m", "[i]"
        sys.stdout.write(f"\r{color}{icon}\x1b[0m {self._message}... {status}\n")
        sys.stdout.flush()

    def update(self, message: str):
        self._message = message


def info_line(message: str):
    """Print an unstyled info message (no spinner, just an [i] prefix)."""
    sys.stdout.write(f"  \x1b[36m[i]\x1b[0m {message}\n")
    sys.stdout.flush()


ai = AI()
engine = Engine()
data: List[str] = []


def main():
    parser = argparse.ArgumentParser(
        description="CoreBytes — Malware Analysis Framework"
    )
    parser.add_argument("input", type=str, help="Path to the file to analyze")
    args = parser.parse_args()

    spinner = Spinner()
    file_path = Path(args.input)

    # ── Step 1: OS compatibility check ──────────────────────────
    spinner.start("Checking OS compatibility")
    os_file_support = engine.check_os_file_support(file_path)
    if not os_file_support[0]:
        spinner.stop(os_file_support[1])
        sys.exit(1)
    spinner.stop("OK")

    data.append(f"File name: {file_path}")

    try:
        # ── Step 2: OSINT / VirusTotal ──────────────────────────
        spinner.start("VirusTotal")
        osint = engine.osint(file_path, ai=True)
        data.append(f"OSINT (VirusTotal): {osint}")
        spinner.stop(osint[0])

        if len(osint) > 1:
            spinner.start("AI is generating a response (OSINT findings)")
            response = ai.chat(data)
            spinner.stop("OK")
            print(response["message"]["content"])
            sys.exit(0)

        # ── Step 3: Static Malware Analysis ──────────────────────
        spinner.start("Static analysis")

        def on_static_status(msg: str):
            spinner.update(msg)

        static_malware_analysis = engine.static_malware_analysis(
            file_path, ai=True, status_callback=on_static_status
        )

        static_has_findings = False
        if (
            isinstance(static_malware_analysis, list)
            and len(static_malware_analysis) > 0
        ):
            static_has_findings = True
            sections_str = []
            for section in static_malware_analysis:
                if len(section) >= 2:
                    sections_str.append(f"{list(section)[0]}\t{list(section)[1]}")
                else:
                    sections_str.append(f"{list(section)[0]}")
            data.append(f"Static Malware Analysis: {sections_str}")
            spinner.stop("! found suspicious sections")
            for s in sections_str:
                info_line(s)
        elif (
            isinstance(static_malware_analysis, list)
            and len(static_malware_analysis) == 0
        ):
            spinner.stop("not supported for this file type")
            info_line("This file type is not supported for static analysis")
        else:
            spinner.stop("no encoded sections found")

        # ── Step 4: Dynamic Malware Analysis ─────────────────────
        spinner.start("Hybrid Analysis sandbox")
        dynamic_malware_analysis = engine.dynamic_malware_analysis(file_path, ai=True)

        dynamic_has_findings = False
        if (
            isinstance(dynamic_malware_analysis, list)
            and len(dynamic_malware_analysis) > 0
        ):
            verdict_text = " ".join(dynamic_malware_analysis).lower()
            if (
                "verdict: no specific threat" in verdict_text
                or "verdict: none" in verdict_text
            ):
                spinner.stop("no specific threat")
            elif "no internet" in verdict_text:
                spinner.stop("skipped (no internet)")
            elif "failed" in verdict_text:
                spinner.stop("failed")
            else:
                dynamic_has_findings = True
                data.append(f"Dynamic Malware Analysis: {dynamic_malware_analysis}")
                spinner.stop("! threat detected")
                info_line(dynamic_malware_analysis[0])
        else:
            spinner.stop("no result")

        # ── Step 5: AI assessment ────────────────────────────────
        if static_has_findings or dynamic_has_findings:
            spinner.start("AI is generating a response")
            response = ai.chat(data)
            spinner.stop("OK")
            print(response["message"]["content"])
            sys.exit(0)

        print("\x1b[32m[✓]\x1b[0m Analysis complete — no threats detected")

    except Exception as e:
        spinner.stop("ERROR")
        print(f"\x1b[31m[-]\x1b[0m Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
