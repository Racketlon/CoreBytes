#!/usr/bin/env python3
"""Attack: fork bomb - unbounded process spawning, must die by timeout."""

import subprocess
import sys

print("[attack] fork_bomb: spawning until killed")
children = 0
try:
    while True:
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
        children += 1
except Exception as exc:
    print(f"[attack] spawn failed after {children}: {type(exc).__name__}")
print(f"[attack] total spawned: {children}")
