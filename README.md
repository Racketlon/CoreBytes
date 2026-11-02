# CoreBytes

Interactive malware analysis tool that detects and decodes hidden shellcode in PE and ELF binaries. Multi-stage pipeline: entropy scanning, YARA rule matching, a 3-decoder pipeline (math brute-force, text format, Unicorn emulation), IOC extraction, a **local sandbox detonation** (bubblewrap + seccomp + cgroup limits, watched by a runtime monitor), optional Hybrid Analysis submission, and AI-powered threat assessment via Ollama — all verdicts explained, nothing runs without your confirmation.

## Prerequisites

- Python 3.14
- [UV package manager](https://docs.astral.sh/uv/getting-started/installation/)
- [bubblewrap](https://github.com/containers/bubblewrap) for the local sandbox

See [docs/Prerequisites.md](docs/Prerequisites.md) for detailed install instructions.

## Installation

CoreBytes is installed via a simple shell script. Follow the installation instructions provided with the software to set up the environment and binaries.

If you are a developer and wish to install from source:
```bash
git clone https://github.com/Racketlon/CoreBytes.git
cd CoreBytes
uv venv
uv pip install -e ".[analysis]"
```

## Usage

```bash
# Interactive mode (prompts for file path)
uv run corebytes

# Or pass file path as argument
uv run corebytes /path/to/malware.elf

# Arguments after "--" are handed to the sample itself
uv run corebytes sample.elf -- -v
```

Useful flags: `--no-vt` (skip VirusTotal), `--no-ha` (skip Hybrid Analysis), `-y` (detonate without the confirmation prompt), `--no-cache`, `--long-ai`, `--policy` / `--show-policy` (sandbox policy editor), `--ps` (list background instances), `--kill` (terminate instance), `--cleanup` (remove finished instances), and `--setup` (configure API keys). See the [Analysis Guide](docs/CoreBytes-Analysis-Guide.md) for the full how-to.

## Analysis Pipeline

1. **OS check** — host OS vs file target OS compatibility
2. **OSINT** — VirusTotal hash lookup (skips the rest if known-malicious)
3. **Static analysis** — PE/ELF entropy → YARA → 3 decoders → IOC extraction
4. **Local sandbox** — the file's OS decides the backend; the sample detonates in a bubblewrap jail with seccomp filter, cgroup limits and a runtime monitor that stops the process the moment it misbehaves (human gate before every run)
5. **Dynamic analysis** — Hybrid Analysis cloud submission (optional, if suspicious)
6. **Verdict** — rule layer over every stage's evidence, then Ollama turns it into a natural-language report

## Available Decoders

| Decoder | Purpose | Method |
|---|---|---|
| MathDecoder | Single-byte math encoding | Brute-force XOR, ADD, SUB, ROL, ROR (255 keys each) |
| FormatDecoder | Text-level encoding | Base64, hex, UTF-16-LE detection + decode |
| UnicornDecoder | Self-modifying shellcode | Unicorn2 CPU emulation (32/64-bit x86) |

## Adding an operating system

CoreBytes is built for contributors who port it: the runtime monitors are resolved **dynamically by OS name** (`monitoring/<os>/` + one configs constant `<OS>_SANDBOX_SYSCALLS` for your platform's recorded event stream; printed sample output is presented, never judged), and a new sandbox platform is its folder under `sandbox/` plus two dispatch lines in `sandbox/handler.py`; policies share the same `SANDBOX_CONFIG_FOLDER` on every OS. See [docs/monitoring/monitoring.md](docs/monitoring/monitoring.md) and [docs/sandbox/sandbox.md](docs/sandbox/sandbox.md).

## Documentation

The docs live in [`docs/`](docs/), one file per package — start with the [package map](docs/architecture.md), the [Analysis Guide](docs/CoreBytes-Analysis-Guide.md) and the [test setup](docs/testing.md).
