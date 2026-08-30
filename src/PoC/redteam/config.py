"""
PoC Redteam Config

Connection and timing constants for the attack simulation.
"""

from pathlib import Path

VM_IP = "192.168.56.102"
VM_USER = "analysis"
SSH_KEY = Path(__file__).resolve().parent / "detonator_key"

HOST_NETIP = "192.168.56.1"
CALLBACK_PORT = 4444
EXFIL_PORT = 8080
BIND_PROBE_PORT = 4445

GUEST_SAMPLE_DIR = "~/poc-samples"
GUEST_POC_DIR = "~/PoC"
GUEST_HOME = "$HOME"

LISTEN_WINDOW_SECONDS = 8
SAMPLE_TIMEOUT_SECONDS = 20

DECOY_FILES = ["report.pdf.bak", "passwords.txt.bak", "thesis.docx.bak"]
