# CoreBytes

Interactive malware analysis tool that detects and decodes hidden shellcode in PE and ELF binaries. Multi-stage pipeline: entropy scanning, YARA rule matching, a 3-decoder pipeline (math brute-force, text format, Unicorn emulation), IOC extraction, a **local sandbox detonation** (bubblewrap + seccomp + cgroup limits, watched by a runtime monitor), optional Hybrid Analysis submission, and AI-powered threat assessment via Ollama — all verdicts explained, nothing runs without your confirmation.

## Prerequisites

- Python 3.14 for a source checkout (runtime build target; the shipped
  executable bundles its own Python, `pyproject.toml` requires `>=3.11`)
- [UV package manager](https://docs.astral.sh/uv/getting-started/installation/)
  (source builds only)
- [bubblewrap](https://github.com/containers/bubblewrap) + `strace` for the
  local sandbox
- [Ollama](https://ollama.com/) (optional, for AI verdicts)

See [docs/Prerequisites.md](docs/Prerequisites.md) for detailed install instructions.

## Installation

### Linux release (recommended)

Grab **only** `corebytes-installer.tar.gz` from the Releases page — it
already contains the `README.md`, `install_corebytes.sh` and the bundled
binary:

```bash
mkdir corebytes && cd corebytes
# download corebytes-installer.tar.gz here
tar -xzf corebytes-installer.tar.gz
chmod +x install_corebytes.sh
./install_corebytes.sh
```

The installer copies the bundled binary into `~/.local/lib/corebytes`,
symlinks it into `~/.local/bin/corebytes`, installs `strace` (and
optionally Ollama + the `gemma3:1b` model), and runs `corebytes --setup` to
store your VirusTotal / Hybrid Analysis keys. Then open a new shell and run
`corebytes`.

### Desktop GUI

A separate `corebytes-gui-installer.tar.gz` gives you the PySide6 desktop
app. Unpack it beside its `install_corebytes_gui.sh` and run that script;
it installs the bundled GUI into `~/.local/lib/corebytes/corebytes-gui`,
symlinks `corebytes-gui` into `~/.local/bin`, and adds a desktop entry.

**`corebytes-installer-all.tar.gz`** contains both bundles and one installer
that asks whether to install the CLI, the GUI or both (recommended). For
scripted installs set `COREKBYTES_INSTALL_MODE=cli|gui|both`; the mode is
validated and the same shared state is used either way.

On Windows the **MSI** installs both the GUI (`main.exe`, with Start Menu and
Desktop shortcuts) and the terminal CLI (`corebytes.exe` + a `corebytes.cmd`
shim on your PATH), plus the runtime bootstrap: Sandboxie-Plus, Sysmon with
the CoreBytes config, Ollama and the `gemma3:1b` model. See
[docs/gui/gui.md](docs/gui/gui.md) and
[docs/workflows/full-trip-windows.md](docs/workflows/full-trip-windows.md).

Both UIs are views over the same services: policies, profiles, the analysis
cache and the background-instance registry are shared through `~/.corebytes`,
so a run or a policy created in the CLI is visible in the GUI and vice versa.

### From source (developers)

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

Useful flags: `--no-vt` / `--skip-osint` (skip VirusTotal), `--no-ha` / `--skip-dynamic` (skip Hybrid Analysis), `--no-cache`, `--long-ai` / `--verbose-ai`, `--policy` / `--show-policy` (companion-policy editor), `--debug` (live syscall trace), `--log` (write the run transcript), `--background` / `-b` (detached run), `--ps` (list background instances), `--check` (instance status/evidence report), `--kill` (terminate instance), `--cleanup` (remove finished instances), and `--setup` (configure API keys).

Profile and policy management: `--profiles` lists built-in and custom
profiles, `--profile NAME` creates or edits a reusable profile, `--policies`
lists per-app companion policies, `--delete-profile NAME` and
`--delete-policy NAME` remove them, and `--cached` prints the shared analysis
cache (file, SHA-256, stages, blocked flag) as a table. A **profile** is a
reusable template; a **policy** is keyed to one app/file name (the `.trusted`
marker distinguishes them). See [docs/sandbox/policy.md](docs/sandbox/policy.md).

There is no automatic "yes" flag: the detonation always asks for confirmation,
so a script cannot answer on its own. See the [Analysis Guide](docs/CoreBytes-Analysis-Guide.md) for the full how-to.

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
