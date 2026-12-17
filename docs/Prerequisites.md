# Prerequisites

Install these once and CoreBytes runs end to end on a Linux machine.
Everything is free/open source and runs **fully local** - no malware cloud, no
telemetry, no sample ever leaves the machine.

## 1. Python 3.14 (source builds)

The shipped Linux release bundles its own Python, so end users do not need
this. A source checkout targets Python 3.14 (`pyproject.toml` requires
`>=3.11`); install it from the
[official Python website](https://www.python.org/downloads/) or from your
distribution:

```bash
python3.14 --version     # 3.14.x
```

Debian/Ubuntu example:

```bash
sudo apt install python3.14 python3.14-venv
```

## 2. uv (package manager)

Install with the
[official uv installer](https://docs.astral.sh/uv/getting-started/installation/):

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

## 3. bubblewrap and strace (the sandbox backend)

CoreBytes detonates samples under **Bubblewrap** (`bwrap`, rootless, user
namespaces, no SUID, no setuid helper) and monitors them using **strace**.
The `strace` wrapper is required for the runtime monitor to see syscalls.

```bash
# Debian / Ubuntu / Kali
sudo apt install bubblewrap strace

# Fedora
sudo dnf install bubblewrap strace
```

User namespaces must be available to your user (they are on a default
install):

```bash
echo a | bwrap --ro-bind / / -- true && echo userns OK
```

## 4. Ollama + a small local model (AI reports)

```bash
# https://ollama.com/download
curl -fsSL https://ollama.com/install.sh | sh
ollama pull gemma3:1b      # the model CoreBytes asks for
```

No Ollama running? The pipeline still works - only the AI panels tell you
so and the user-visible verdicts stay correct.

## 5. Internet reputation APIs (optional)

The OSINT stage asks VirusTotal for the file hash and the dynamic tests ask
Hybrid Analysis. Both are **optional**.

You can set these as environment variables:
```bash
export VIRUSTOTAL_API_KEY="..."       # env only, never committed
export HYBRID_ANALYSIS_API_KEY="..."  # env only
```

Or use the interactive setup tool:
```bash
corebytes --setup
```

Run without keys and the panels show `No Internet` for those lookups; every
other stage runs untouched.

## 6. Install CoreBytes

```bash
git clone https://github.com/Racketlon/CoreBytes.git
cd CoreBytes
uv venv
uv pip install -e ".[analysis]"     # sandbox engine, analysers + CLI deps
uv pip install pytest               # only if you want to run the test suite
```

Then the CLI is just:

```bash
corebytes --help
```

## 7. The native engine (CoreBytes 2.0, optional)

The static analysers run in a compiled Rust engine (`corebytes_engine`) for
speed, with the pure-Python implementation as an automatic fallback: if the
engine is absent, or any single call into it fails, CoreBytes uses the Python
path for that step — same result, slower. Confirm which is active with
`corebytes --engine-info`.

Installed builds (any installer archive / `CoreBytes.msi`) bundle the engine, so
it is always present there. In a **source checkout** the engine needs a Rust
toolchain and is built out-of-band, so it is *not* a uv-managed package — a plain
`uv sync` / `uv run` prunes it from `.venv`, and `--engine-info` then reports the
Python fallback. Build it (needs [rustup](https://rustup.rs) + `maturin`):

```bash
uv pip install maturin
cd rust/corebytes_engine && maturin develop --release   # installs into the active venv
```

`maturin develop` installs into the **active** virtualenv. If you work in a
global `~/.venv`, build there — but do not run `uv sync` against it (it prunes
anything outside the project's deps, which is what strips `maturin`); for the
full installer build from a non-project venv, use
`COREBYTES_SKIP_SYNC=1 ./installers/build_corebytes.sh`. See the README's *The
native engine* section for details.
