# Prerequisites

Install these once and CoreBytes runs end to end on a Linux machine.
Everything is free/open source and runs **fully local** - no malware cloud, no
telemetry, no sample ever leaves the machine.

## 1. Python 3.13 (source builds)

The shipped Linux release bundles its own Python, so end users do not need
this. A source checkout pins Python 3.13 in `.python-version` (`pyproject.toml`
allows `>=3.11`); install it from the
[official Python website](https://www.python.org/downloads/), from your
distribution, or let uv fetch it with `uv python install 3.13`:

```bash
python3.13 --version     # 3.13.x
```

Debian/Ubuntu example:

```bash
sudo apt install python3.13 python3.13-venv
```

Why 3.13 and not 3.14? The static engine depends on `yara-python`, whose newest
release (4.5.4) only publishes wheels up to CPython 3.13. On 3.14 uv falls back
to building it from source, which fails against OpenSSL 3.x/4.x headers (the
bundled authenticode parser uses OpenSSL structs that are opaque there). The
pin keeps `uv sync` on the prebuilt manylinux wheel.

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

**upx (optional) - unpacking packed executables.** If `upx` is installed,
CoreBytes unpacks UPX-packed PE/ELF files inside a bubblewrap box before static
analysis, so the scanners read the real payload instead of a compressed blob.
Without it that step fails closed and the packed bytes are analysed as-is, so
upx only ever adds detail - it never relaxes a verdict. The installer offers it
as a selectable component; to add it by hand:

```bash
sudo apt install upx-ucl     # Debian/Ubuntu/Kali (the package is upx-ucl)
sudo pacman -S upx           # Arch/CachyOS   (dnf / zypper / apk: upx)
```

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
uv sync                               # pinned Python + default groups
uv pip install pytest                 # only if you want to run the test suite
```

`uv sync` installs the CLI, analysers and dev tools from the lockfile, so pytest
is already there; the explicit line stays for setups that make the venv by hand.

Then the CLI is just:

```bash
uv run corebytes --help
```

(or `corebytes --help` after `source .venv/bin/activate`).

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
