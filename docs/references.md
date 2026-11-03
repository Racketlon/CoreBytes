# CoreBytes References

Everything CoreBytes builds on: the libraries and binaries doing the real
work, the formats and kernel features the sandbox relies on, the APIs the
reputation stages talk to, and the information sources that shaped the
detector rules.

Not the how-to and not the internal design — that is
`docs/CoreBytes-Analysis-Guide.md`, the package map in `docs/architecture.md`,
and the workflows with the designed sample in `docs/workflows/`.

| Group | Short version |
|---|---|
| Local engines | python-magic, LIEF, pefile, yara-python, unicorn, libseccomp |
| Isolation | bubblewrap, xdg-dbus-proxy, systemd cgroup2 |
| Reputation | VirusTotal API v3, Hybrid Analysis / Falcon Sandbox API v2 |
| AI | Ollama, Gemma |
| Formats/Kernel | ELF, PE, seccomp BPF, sockaddr_in |
| Python stdlib | argparse, tomllib, hashlib, select, ctypes |
| Ideas | Shannon entropy, printable-ratio scoring, stageless payload configs |

---

## Part A — Local engines

| Technology | Where | Role | Documentation |
|---|---|---|---|
| [python-magic](https://github.com/ahupp/python-magic) | `analysis/static/detect_os.py` | libmagic bindings → file-type keywords for OS detection | `man 1 file`, libmagic docs |
| [LIEF](https://lief.re/doc/) | `analysis/static/elf_analyzer.py` | ELF parsing: sections, imports, dynamic symbols, entropy inputs | lief.re manuals |
| [pefile](https://github.com/erocarrera/pefile) | `analysis/static/pefile_analyzer.py` | PE parsing: sections + `IMAGE_SCN_MEM_EXECUTE` (`0x20000000`) | pefile README |
| [YARA](https://virustotal.github.io/yara/) + [yara-python](https://yara-python.readthedocs.io/) | `analysis/static/yara_analyzer.py` | compile `*.yar*`; rule set starts with `shikata_ga_nai.yara` | YARA documentation — rule syntax |
| [Unicorn Engine](https://www.unicorn-engine.org/) (`unicorn>=2.1.4`) | `analysis/static/decoders/unicorn_decoder.py` | emulates the payload's decoder stub (x86-32/64), captures memory writes as the decoded output | unicorn-engine docs |

Buffer cap: input is trimmed to `DECODER_MAX_DECODE_BYTES = 1 MiB` before any
decoder sees it; the emulator is additionally bounded by 30 000 ms and
200 000 instructions.

### The local sandbox stack

| Piece | Where | Role |
|---|---|---|
| [bubblewrap (bwrap)](https://github.com/containers/bubblewrap) | `sandbox/linux/backends.py` | builds confinement via unprivileged user namespaces |
| [xdg-dbus-proxy](https://gitlab.freedesktop.org/xdg/xdg-dbus-proxy) | `sandbox/linux/sandbox.py` (`_start_dbus_proxy`) | filtered `--talk=<name>` D-Bus socket for granted policies |
| [systemd](https://www.freedesktop.org/wiki/Software/systemd/) user scopes | `sandbox/linux/limits.py` | cgroup2 caps: `-p MemorySwapMax=0 -p MemoryMax=... -p TasksMax=... -p CPUQuota=...%` |
| [libseccomp](https://github.com/seccomp/libseccomp) | `sandbox/linux/seccomp.py` | builds BPF denylist/allowlist via ctypes; `bwrap --seccomp <fd>` applies it |

Kernel features underneath, read directly from kernel docs:

| Feature | Docs to read | Used for |
|---|---|---|
| user namespaces | `man 7 user_namespaces` | rootless confinement (no root daemon) |
| seccomp BPF | `man 2 seccomp` | layer 2: syscall filtering (denylist = 27 blocked calls) |
| cgroup2 containers | `man 7 cgroups` + systemd.scope(5) | layer 3: memory/cpu/task caps |
| mount namespaces + tmpfs | `man 7 mount_namespaces`, `man 5 tmpfs` | layer 1: filesystem view (`SANDBOX_RUNTIME_ROOTS` + allowed `/etc` files) |

Why the trace connect row counts as C2 evidence (see `LINUX_SANDBOX_SYSCALLS`): a beacon in a
networkless sandbox shows up as a real `connect(...)` syscall line in the
strace stream — the supported man page to compare is `man 2 connect` and
its `ECONNREFUSED`/`ENETUNREACH` futures (glibc resolver prose like
`getaddrinfo`/EAI_* strings is sample-controlled text and no longer evidence).

---

## Part B — Reputation services

| Service | Where | Reference |
|---|---|---|
| VirusTotal v3 | `osint/virustotal.py` | API reference docs.virustotal.com/reference/files-info (GET `/files/<hash>`, header `x-apikey`) |
| Hybrid Analysis / CrowdStrike Falcon Sandbox v2 | `analysis/dynamic/hybrid_analysis.py` | Hybrid Analysis API docs; endpoint `POST /api/v2/submit`, `GET /api/v2/report/<id>/state|summary`, header `api-key`, UA `Falcon Sandbox`, multipart `environmentId` 140/330/... |

Both exhaust on `No Internet` (2 s probe to `8.8.8.8:53`) and never block a
run on their absence. Keys live in `~/.corebytes/.env`
(`VIRUSTOTAL_API_KEY`, `HYBRID_ANALYSIS_API_KEY`; the checkout fallback is
`src/corebytes/config/.env`, template `src/corebytes/config/.env.example`).

---

## Part C — AI

| Piece | Notes |
|---|---|
| [Ollama](https://ollama.com) | local server, `corebytes.ai` module is a thin chat wrapper |
| [Gemma](https://ai.google.dev/gemma) (`gemma3:1b`) | the shipped default model — short verdict = 3 sentences / 420 chars |
| Verdict guardrail | the required sentence is computed in `cli/verdict.py` and forced under model prose; the model never owns the decision |

---

## Part D — Formats and structures

| Item | Where it matters | Reference |
|---|---|---|
| ELF format | `elf_analyzer.py`, `elf.h` | `man 5 elf` |
| PE format | `pefile_analyzer.py` | [PE document (MS PE format)](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) |
| `sockaddr_in`/`AF_INET` | structural scan in `ioc_extractor.py` (`b"\x02\x00"` + big-endian port) | `man 7 ip`, `man 3 inet_pton` |
| seccomp BPF | `seccomp.py` | `man 2 seccomp` |
| x86-64 instruction encodings (REX prefixes `0x40–0x4F`) | IP sanity filter in `ioc_extractor.py` | Intel SDM Vol. 2 (instruction encoding) |

---

## Part E — The Python standard library stack

| Dependency | Where |
|---|---|
| `argparse` | `cli/arguments.py` |
| `tomllib` | `sandbox/linux/policy.py` (policy TOML load) |
| `hashlib` (+ `file_digest`) | `utils/hashing.py` |
| `select` (I/O multiplexing) | `sandbox/linux/sandbox.py` (monitor loop) |
| `ctypes` | `seccomp.py` (libseccomp symbols), `limits.py` (prlimit) |
| `subprocess` (`start_new_session`, `pass_fds`) | sandbox + dbus proxy |
| `pathlib`, `shutil` | everywhere; `shutil.which` for bare-name lookup |
| `hmac.compare_digest` | `security/human_gate.py` |
| `json`, `collections.Counter` | `utils/json_formatter.py`, `decoder_analyzer.py` |
| `rich` (`rich>=15.0.0`) | every user-facing panel and prompt |
| `python-dotenv` | `config/env.py` (`VIRUSTOTAL_API_KEY`, `HYBRID_ANALYSIS_API_KEY`) |
| `requests` | VT + Hybrid Analysis clients |

Third-party pinned in `pyproject.toml`:
`ollama, python-dotenv, requests, rich` (core) and
`lief>=0.17.6, pefile>=2024.8.26, python-magic>=0.4.27, unicorn>=2.1.4,
yara-python>=4.5.4` (extra `analysis`).

---

## Part F — Information sources that shaped the detectors

| Idea | Source | Applied as |
|---|---|---|
| Shannon entropy | C. E. Shannon, *A Mathematical Theory of Communication* (1948) | per-section 0.0–8.0 scoring in `entropy.py` |
| printable-ratio scoring | shellcode-hunting heuristics; the `strings(1)` printable range `[0x20, 0x7e]` plus tab/CR/LF | `math_decoder` winner selection (`MATH_DECODER_PRINTABLE_THRESHOLD = 0.4`) |
| mettle config conventions (Metasploit mettle stageless payload flags `-U/-u/-d`) | mettle source tree (github.com/rapid7/mettle) | the C2 config line the plain-data pass makes visible (`tcp://192.168.56.1:13337` inside `Spotify.elf`) |
| stageless payload generation | Metasploit msfvenom docs ("stageless payloads") | the designed sample pair (`Spotify.elf` via msfvenom, `service_sync` via gcc) |
| kernel module abuse (init_module/finit_module) | `man 2 init_module` | sandbox denylist + trace signal (root/kernel access) |
| exfiltration over network | MITRE ATT&CK exfil/persistence trees (rough families, no T-id levels stored) | trace signals: connect/decoy writes, persistence, ransomware renames |
| DNS-blind offline behaviour | strace socket lines | network attempt signal (`connect(...sa_family=AF_INET` row in the trace) |

Tuning note: `IOC_*` regexes, `LINUX_SANDBOX_SYSCALLS` and all thresholds live in
one file, `config/configs.py`, so every detector rule can be traced back to
the references above in one place.
