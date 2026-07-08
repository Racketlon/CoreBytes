# CoreBytes

Interactive malware analysis tool that detects and decodes hidden shellcode in PE and ELF binaries. Uses multi-stage analysis: entropy scanning, YARA rule matching, a 3-decoder pipeline (math brute-force, text format, Unicorn emulation), IOC extraction, Hybrid Analysis sandboxing, and AI-powered threat assessment via Ollama.

## Prerequisites

- Python 3.14
- [UV package manager](https://docs.astral.sh/uv/getting-started/installation/)

See [docs/Prerequisites.md](docs/Prerequisites.md) for detailed install instructions.

## Installation

```bash
git clone https://github.com/Racketlon/CoreBytes.git
cd CoreBytes
uv pip install -e .
```

## Usage

```bash
# Interactive mode (prompts for file path)
uv run corebytes 

# Or pass file path as argument
uv run corebytes /path/to/malware.exe
```

## Analysis Pipeline

1. **OS check** — host OS vs file target OS compatibility
2. **OSINT** — VirusTotal hash lookup (skips rest if known-malicious)
3. **Static analysis** — PE/ELF entropy → YARA → 3 decoders → IOC extraction
4. **Dynamic analysis** — Hybrid Analysis sandbox submission (if suspicious)
5. **AI assessment** — Ollama generates a 2-3 sentence natural-language report

## Available Decoders

| Decoder | Purpose | Method |
|---|---|---|
| MathDecoder | Single-byte math encoding | Brute-force XOR, ADD, SUB, ROL, ROR (255 keys each) |
| FormatDecoder | Text-level encoding | Base64, hex, UTF-16-LE detection + decode |
| UnicornDecoder | Self-modifying shellcode | Unicorn2 CPU emulation (32/64-bit x86) |
