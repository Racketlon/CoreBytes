<div align="center">

<img src="Logo/CoreBytes.png" alt="CoreBytes" width="520">

**Interactive malware analysis — static decoding, local sandbox detonation and grounded AI verdicts.**

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-v1.2.0-brightgreen.svg)](https://github.com/Racketlon/CoreBytes/releases)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows-lightgrey.svg)](#install)
[![Tests](https://img.shields.io/badge/tests-580%20passed-brightgreen.svg)](docs/testing.md)

[Analysis Guide](docs/CoreBytes-Analysis-Guide.md) ·
[Documentation](docs/architecture.md) ·
[GUI](docs/gui/gui.md) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

</div>

---

## What CoreBytes does

CoreBytes analyses PE and ELF binaries for hidden shellcode, then runs the
sample in a real sandbox — under **bubblewrap + seccomp + cgroups** on Linux or
a **Sandboxie-Plus box watched by Sysmon** on Windows — and lets a local AI
explain the facts. The decision to run or refuse is made by a rule layer over
the collected evidence; the model never changes a verdict and nothing is
detonated without your confirmation.

The desktop app and the CLI are two views over the same services. Policies,
profiles, the analysis cache and background runs created in one interface are
immediately visible in the other through `~/.corebytes`.

> **This is a malware-analysis tool, not a toy.** Run samples only in the
> provided sandbox and only on a machine you are willing to reimage.

---

## Highlights

| | Feature | What it gives you |
|---|---|---|
| 🧪 | **Static engine** | OS detection, entropy scoring, YARA rules, a three-decoder pipeline and IOC extraction (IPs, URLs, domains, ports, socket structures, DLLs, APIs, paths, commands) |
| 📄 | **Document inspection** | PDF, Office (docx/xlsx/pptx), legacy OLE and RTF scanned for auto-actions, JavaScript, VBA macros (decompiled with oletools), DDE fields, remote-template links and embedded objects. Structural findings are *hints*; an **execution indicator** (powershell, cmd.exe, WScript.Shell … in a macro, DDE field or launch action) flags the document malicious, the same tier as a YARA hit |
| 🌐 | **Reputation** | VirusTotal hash lookup and optional Hybrid Analysis submission |
| 🛡️ | **Local sandbox** | Namespaces, read-only view, fake identity, seccomp denylist, cgroup caps and a syscall monitor that stops the sample the moment it misbehaves |
| 🎣 | **Behaviour evidence** | Honeypot decoys and signal tables; printed output is shown but never trusted as evidence |
| 🤖 | **Grounded AI** | Ollama (`gemma3:1b`) writes a short verdict or a full report; Investigation answers from a compact evidence digest, not from the file name |
| 🖥️ | **Desktop GUI** | Tray, drag & drop, notifications, read-only tables, report with false-positive toggle, AI chat, light/dark/system themes |
| ⌨️ | **CLI parity** | `--background`, `--ps`, `--check`, `--kill`, `--cleanup`, `--profiles`, `--policies`, `--cached` and more |
| 💾 | **Content-hash cache** | Identical bytes are not re-scanned; stale flags are re-derived from stored evidence |

---

## Install

### Recommended — one installer, your choice

Download **`corebytes-installer-all.tar.gz`** (Linux) or **`CoreBytes.msi`**
(Windows) from the [latest release](https://github.com/Racketlon/CoreBytes/releases).

**Linux**

```bash
mkdir corebytes && cd corebytes
tar -xzf corebytes-installer-all.tar.gz
chmod +x install_corebytes_all.sh
./install_corebytes_all.sh        # asks: CLI / GUI / both
```

For scripted installs: `COREBYTES_INSTALL_MODE=cli|gui|both ./install_corebytes_all.sh`.

**Windows**

> [!IMPORTANT]
> **Prepare Sysmon first (2 minutes, no command line).** The Windows sandbox
> uses Sysmon to observe process, file and network events. Microsoft does not
> allow installing it silently, so you just place the extracted files — the
> CoreBytes installer does the rest (accepts the EULA, applies the config,
> starts the service).
>
> 1. Download <https://download.sysinternals.com/files/Sysmon.zip>.
> 2. Extract the ZIP and **move the whole `Sysmon` folder to
>    `C:\Program Files\Sysmon`** (it must contain `Sysmon64.exe`).
> 3. Run `CoreBytes.msi` as Administrator. The installer finds
>    `C:\Program Files\Sysmon\Sysmon64.exe`, installs it with the bundled
>    `sysmon-corebytes.xml`, accepts the EULA and starts the service — you do
>    not run any Sysmon command yourself.

`CoreBytes.msi` installs the GUI, a `corebytes` command on your PATH,
Sandboxie-Plus, Ollama and `gemma3:1b`. Open a new terminal and run
`corebytes --help`.

Separate archives (`corebytes-installer.tar.gz`, `corebytes-gui-installer.tar.gz`,
`corebytes-installer-windows.zip`) are available if you only want one interface.
See [docs/Prerequisites.md](docs/Prerequisites.md) for platform details.

### From source

```bash
git clone https://github.com/Racketlon/CoreBytes.git
cd CoreBytes
uv venv
uv sync                               # CLI + GUI + analysis engine + dev tools
uv run corebytes --help
uv run python -m corebytes.gui.main   # or: uv run corebytes-gui
```

### The native engine (CoreBytes 2.0)

The static analysers (parsers, entropy, strings/IoC, YARA, decoders) run in a
native Rust engine, `corebytes_engine`, for speed. **It is optional:** if the
engine cannot be loaded, or any single call into it fails, CoreBytes
transparently falls back to the pure-Python implementation for that step — you
get the same result, only slower, never a missing or wrong one. Check which path
is active with:

```bash
uv run corebytes --engine-info     # "present (…)" or "not available, using the pure-Python path"
```

- **Installed builds always include the engine.** The frozen `corebytes` binary
  (from any installer archive or `CoreBytes.msi`) bundles the compiled engine, so
  it loads in every shell. If `corebytes` on your `PATH` reports the engine as
  *not available* in a fresh shell, a **development** `corebytes` (a venv console
  script) is shadowing the installed one — check with `which -a corebytes`.

- **In a source checkout, `uv sync` removes the engine.** The engine is built
  out-of-band (it needs a Rust toolchain), so it is not one of uv's managed
  packages; a plain `uv sync` / `uv run` prunes it from `.venv`, after which
  `--engine-info` reports the Python fallback. Rebuild it into the venv with
  either:

  ```bash
  ./installers/build_corebytes.sh                      # full build (also makes the installer)
  # or just the engine, for iterating:
  cd rust/corebytes_engine && maturin develop --release
  ```

- **Building from a different venv than the project `.venv`.** `build_corebytes.sh`
  builds into the active virtualenv (`$VIRTUAL_ENV`) when one is set, else the
  project `.venv`. Because `uv sync` would prune a non-project env (this is what
  strips `maturin` from a global `~/.venv`), the script refuses to sync one
  unless you pass `COREBYTES_SKIP_SYNC=1` and manage that env yourself:

  ```bash
  source ~/.venv/bin/activate
  # ensure cli+analysis deps, maturin and pyinstaller are installed in ~/.venv
  COREBYTES_SKIP_SYNC=1 ./installers/build_corebytes.sh
  ```

---

## Usage at a glance

```bash
uv run corebytes sample.elf                     # analyse a file
uv run corebytes report.pdf                     # inspect a document (static-only)
uv run corebytes sample.elf --no-cache          # ignore the cache, re-analyse
uv run corebytes --version                       # print the version and exit
uv run corebytes --engine-info                   # report the native engine status
uv run corebytes --background chrome            # detached sandbox run
uv run corebytes --ps                           # list instances
uv run corebytes --check chrome                 # status and evidence
uv run corebytes --policies                     # per-app policies
uv run corebytes --cached                       # shared analysis cache
uv run corebytes --setup                        # API keys
```

### Executable modes (CoreBytes 2.0)

CoreBytes is moving to one executable with several modes, selected by a
bare-word first argument:

```bash
uv run corebytes sample.elf       # (default) the analysis CLI — no keyword needed
uv run corebytes gui              # the PySide6 desktop shell (same as corebytes-gui)
uv run corebytes daemon           # per-user downloads-triage background service
uv run corebytes run --profile X  # launch an app box (Linux; needs the helper)
uv run corebytes settings ...     # view/change the user-tunable settings
uv run corebytes helper           # privileged root helper (separate binary; stubbed here)
```

`helper` here is a **fail-closed stub** — the privileged helper is a separate,
root-only binary (`corebytes-helper`). Anything that is not one of these
keywords — a file path, a flag such as `--version`, or no argument at all — is
the classic analysis CLI, so existing commands are unchanged. (A file literally
named after a mode must be given with a path, e.g. `./gui`.)

### Settings (`corebytes settings`)

User-tunable values live in `~/.corebytes/settings.json`, a **curated allowlist**
of detection and timeout knobs — the entropy level, the Hybrid Analysis timeout,
a few perf settings. They override the shipped defaults in `config/configs.py`;
every value is bounded and no setting can reach a confinement knob (the human
gate, seccomp, policy). The GUI Settings tab is the other view of the same file.

```bash
uv run corebytes settings                      # list every setting and its value
uv run corebytes settings set entropy_threshold 6.5
uv run corebytes settings get ha_timeout_seconds
uv run corebytes settings reset entropy_threshold
uv run corebytes settings reset-all
```

An out-of-range or unknown setting is refused; a corrupt settings file falls back
to the shipped defaults (fail closed).

CoreBytes options work before or after the file path; anything after a `--`
separator is passed to the sample itself. A file the host cannot natively
execute — a document, or a binary built for the other OS — is still inspected
statically (and via OSINT and the cloud sandbox); it is simply not detonated
here. Structural findings stay hints, but a document execution indicator
(powershell/cmd in a macro, DDE field or launch action) flags it malicious.

There is deliberately **no auto-yes flag**: every detonation shows the resolved
policy and waits for a human decision. See the
[Analysis Guide](docs/CoreBytes-Analysis-Guide.md) for the full walkthrough.

---

## Architecture

```mermaid
flowchart LR
  A[CLI] --> S[Shared services<br/>analysis / policy / registry]
  B[GUI] --> S
  S --> E[Native engine<br/>corebytes_engine · Rust]
  S --> C[(Analysis cache)]
  S --> P[(Policies & profiles)]
  S --> R[(Instance registry)]
  S --> G[Human gate<br/>no auto-yes]
  G --> X[Sandbox<br/>bwrap+seccomp / Sandboxie]
  X --> M[Monitor<br/>strace / Sysmon]
  S --> V[Verdict rules]
  M --> V
  V --> AI[Ollama gemma3:1b<br/>phrases, never decides]
```

The Rust engine returns *facts*; Python owns every decision. The sandbox runs an
untrusted binary only after an interactive human approval, and the model only
rephrases a verdict `cli/verdict.py` has already computed. Deep dives:
[architecture](docs/architecture.md) ·
[Linux + Windows sandbox](docs/sandbox/sandbox.md) ·
[Windows internals](docs/sandbox/windows.md).

The GUI never reimplements sandbox or verdict logic — it is a view over the
same services the CLI uses. Adding an OS means one folder under `monitoring/`
plus one under `sandbox/`; see
[docs/monitoring/monitoring.md](docs/monitoring/monitoring.md).

---

## Documentation

- [Package map](docs/architecture.md)
- [Analysis Guide](docs/CoreBytes-Analysis-Guide.md)
- [GUI guide](docs/gui/gui.md)
- [Policy & profiles](docs/sandbox/policy.md)
- [Verdict rules](docs/cli/verdict.md)
- [Testing](docs/testing.md)
- [Workflows](docs/workflows/workflows-and-pipelines.md)

---

## Matura snapshot

The branch `Matura_Arbeit` and the tag `matura-arbeit-final` are a frozen
reference for the submitted Matura thesis. Both point to commit `31ad48b`.
Please do not push to `Matura_Arbeit`, rewrite it, delete it, merge it, or move
and delete the tag. Continue development on `master` or in a new branch. No
thesis files are published in this repository.

---

## Security

CoreBytes handles untrusted code. Please read
[SECURITY.md](SECURITY.md) before reporting a vulnerability, and
[PATCHED.md](PATCHED.md) for the audit findings already fixed. Do not open
malware samples outside the sandbox.

---

## Contributing

Contributions are welcome — start with [CONTRIBUTING.md](CONTRIBUTING.md) and
the [Code of Conduct](CODE_OF_CONDUCT.md). Run the test suite before opening a
pull request:

```bash
uv run pytest tests/sandbox tests/cli tests/core tests/security tests/gui -q
```

---

## License

CoreBytes is licensed under the [GNU GPL v3.0](LICENSE).
