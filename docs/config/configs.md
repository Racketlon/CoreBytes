# Configuration: `config/configs.py`

`configs.py` is the one place every threshold, pattern and policy cap lives
— each value can be traced back to a detector decision. `constants.py`
collects the values that are *not* tuning (fixed ABI, kernel codes), and
`env.py` loads the API keys.

## The three layers

```mermaid
flowchart TD
  subgraph fixed["constants.py — FIXED ABI (invariant 7)"]
    direction TB
    C1["kernel / libseccomp codes<br/>(SCMP_ACT_*)"]
    C2["OS paths, RUNTIME_DIR, APPS_DIR"]
    C3["structural addresses, cache file modes"]
  end
  subgraph tune["configs.py — TUNABLE DEFAULTS"]
    direction TB
    T1["thresholds, patterns, prompts"]
    T2["policy caps (POLICY_DETONATE_*)"]
    T3["seccomp lists, runtime roots, /etc allow"]
  end
  subgraph user["settings.py + ~/.corebytes/settings.json — USER OVERRIDES (Phase 4)"]
    direction TB
    U1["curated allowlist only<br/>(entropy level, HA timeout, perf knobs)"]
    U2["each: id → configs global → hard bounds"]
  end

  fixed -->|"never user-tunable"| ENGINE["the engine / sandbox / verdict layers"]
  tune --> APPLY["apply_user_overrides(globals()) at end of configs load"]
  user --> APPLY
  APPLY -->|"validate vs allowlist, clamp to bounds,<br/>skip unknown/out-of-range (fail closed)"| ENGINE
  user -.->|"confinement knobs deliberately ABSENT:<br/>human gate, seccomp lists, policy resolution, paths"| BLOCK["cannot be reached by a setting"]
```

The override step rebinds only allowlisted `configs.py` globals *before* any
consumer imports them, never raises, and can touch **no confinement knob**.
Both `corebytes settings` (CLI) and the GUI Settings tab are views over the
one `settings.json` (invariant 6) — see [`settings.md`](settings.md) for the
allowlist, bounds and the override contract in full.

## User overrides: `config/settings.py` + `~/.corebytes/settings.json`

A subset of `configs.py` is **user-tunable at runtime** through
`config/settings.py` (Phase 4). It owns a curated *allowlist* of settings — the
entropy level, the Hybrid Analysis timeout, a few perf knobs — each with an id,
the `configs.py` global it maps to, and hard bounds. At the end of its own load
`configs.py` calls `apply_user_overrides(globals())`, which reads
`~/.corebytes/settings.json`, validates each entry against the allowlist, and
rebinds only the allowed globals before any consumer imports them. Anything
missing, unknown or out of range is skipped and the shipped default stands (fail
closed), and the function never raises, so a bad settings file can never break
config loading. Only allowlisted ids are touchable, so **no setting can reach a
confinement knob** (the human gate, seccomp lists, policy resolution, sandbox
paths are deliberately absent). The CLI (`corebytes settings`) and the GUI
Settings tab are two views over this one file (invariant 6).

## Tuning table

| Constant | Value | Used for |
|---|---|---|
| `THRESHOLD` | 4.0 | high-entropy section pass (ELF and PE) |
| `PE_SECTION_HIGH_ENTROPY_THRESHOLD` | 5.0 | the `is_encoded` flag on PE sections |
| `DECODER_MAX_DECODE_BYTES` | 1 MiB | decode window per section |
| `MATH_DECODER_PRINTABLE_THRESHOLD` | 0.4 | math-decoder acceptance |
| `UNICORN_TIMEOUT_MS` / `UNICORN_MAX_INSTRUCTIONS` | 30000 / 200000 | emulation budget |
| `YARA_THREAT_HIGH_MATCHES` / `_SUSPICIOUS_MATCHES` | 3 / 1 | YARA threat levels |
| `IOC_MIN_STRING_LENGTH` | 4 | "strings" minimum |
| `IOC_FP_IP_THRESHOLD` | 5 | decoded-noise IP flood suppression in the display |
| `IOC_URL_PATTERN` | `scheme://...` / `www.` | URL extraction (matches `tcp://` too) |
| `IOC_ENDPOINT_PATTERN` | `scheme://IPv4:port` only | the AI-overview endpoint line |
| `IOC_NOISE_SECTION_PREFIXES` | `.debug_`, `.strtab`, `.symtab`, `.shstrtab`, `.comment`, `.note.` | verdict noise collapse |
| `AI_MODEL` | `gemma3:1b` | local Ollama model |
| `AI_SHORT_MAX_SENTENCES` / `_CHARS` / `_TOKENS` | 3 / 420 / 160 | short-verdict caps |
| `HUMAN_GATE_LENGTH` / `_ATTEMPTS` | 8 / 3 | human-gate puzzle |
| `HYBRID_ANALYSIS_CHECK_INTERVAL` / `_MAX_WAIT_TIME` | 5 s / 300 s | cloud polling |
| `CACHE_DEFAULT_PATH` | `~/.corebytes/analysis-cache.json` | cache storage location |
| `LINUX_SANDBOX_SYSCALLS` / `WINDOWS_SANDBOX_SYSCALLS` | line-anchored crime patterns per OS: Linux rows scan the **strace** stream, Windows rows (DNS / connect / file / registry) scan the normalized **Sysmon** stream | each OS judges the stream written by a *trusted* tracer (strace on Linux, Sysmon on Windows) — what the sample *does*, never what it prints; every row is anchored to the start of a trace line (a quoted buffer/argv can fake crime text), `execve`/process-create match only the executed path; naming convention `<OS>_SANDBOX_SYSCALLS` — there is **no** sample-output table: printed content is sample-controlled and is not evidence |
| `SANDBOX_TRACE_SYSCALLS` | `ptrace`, `process_vm_readv`, `process_vm_writev` | syscalls unblocked *for the tracer* while the strace wrapper runs; stays confined to the jail's own pid namespace |
| `SANDBOX_HONEYPOT_FILES` | 3 decoy paths (`Documents/`, `Photos/`) | planted honeypots mounted read-only into the ephemeral home when `trace` is on; the honeypot detector derives its patterns from this exact list |
| `SANDBOX_CONFIG_FOLDER` | `~/.corebytes/sandbox` | sandbox policy storage; deliberately the **same** folder for every platform — no per-OS constants |
| `SANDBOX_SECCOMP_DENYLIST` | 27 syscalls | seccomp denylist |
| `SANDBOX_SECCOMP_ALLOWLIST` | ~90 syscalls | seccomp allowlist |
| `SANDBOX_RUNTIME_ROOTS` / `SANDBOX_ETC_ALLOW` | `/usr /lib /lib64 /bin /sbin` / 24 `/etc` entries | filesystem view |
| `POLICY_DETONATE_*` | 1024 MB, 128 pids, 200 % cpu, 30 s | detonate policy caps |

### Windows Sandboxie box (tunable)

The Windows detonation knobs. Full wiring in
[`docs/sandbox/windows.md`](../sandbox/windows.md).

| Key | Value | Meaning |
|---|---|---|
| `SANDBOXIE_CLOSED_PROFILE_PATHS` | Downloads, Documents, Desktop, Pictures, Videos, Music, AppData, `.ssh`, `.aws`, **`.corebytes`** | home-relative folders a **detonate** box closes (read-blocked). `.corebytes` is closed because `~/.corebytes/.env` holds the API keys — a sample must not read them off disk (invariant 10). App/browser boxes keep the normal view |
| `SANDBOXIE_COPY_ROOT_CANDIDATES` | `C:\Sandbox`, `D:\Sandbox` | where Sandboxie copies boxed images; seeds the Sysmon ancestry filter's box-path spellings |
| `SANDBOXIE_LAUNCH_WINDOW_SECONDS` / `SANDBOXIE_POLL_SECONDS` | 3.0 / 0.5 | the watch loop's launch-detection window and poll cadence |
| `SANDBOXIE_INFRA_EXACT` / `_PREFIXES` | `start.exe` / `sandboxie…` | process names filtered out of the `/listpids` emptiness oracle (the launcher is **not** filtered, so a run is detected early) |

The box launcher itself is a fixed value: `WINDOWS_BOX_LAUNCHER_NAME =
cb_box_launcher.exe` in `constants.py`, shipped from `rust/corebytes_box_launcher`
into the package `bin/` by the Windows build (git-ignored artifact).

## Fixed values (`constants.py`)

Also derived from numbers *not* to be tuned: seccomp action codes
(`SCMP_ACT_ALLOW`, `SCMP_ACT_ERRNO`), the Unicorn memory layout
(`UNICORN_CODE_BASE` … `UNICORN_MEMORY_SIZE`), cache file modes
(`CACHE_MODE_DIR = 0o700`, `CACHE_MODE_FILE = 0o600`), `RUNTIME_DIR`,
and `APPS_DIR = ~/.local/share/corebytes/apps` (the persistent
per-sample sandbox home).

## Secrets (`config/env.py`)

`Env` loads `config/.env` (python-dotenv). Keys in use:

| Key | Belongs to |
|---|---|
| `VIRUSTOTAL_API_KEY` | `osint/virustotal.py` |
| `HYBRID_ANALYSIS_API_KEY` | `analysis/dynamic/hybrid_analysis.py` |

Template: `config/.env.example`. `get_env_key` returns the literal string
``"None"`` when a key is unset — callers treat that as "no key", so a missing
"$service" degrades to a report (`No Internet`), never a crash.
