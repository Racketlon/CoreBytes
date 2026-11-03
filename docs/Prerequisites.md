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
