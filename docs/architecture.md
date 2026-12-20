# Architecture

How CoreBytes is put together: package map, layer ownership and the data
structures that cross module boundaries.

| Overview doc | Where |
|---|---|
| user how-to | `docs/CoreBytes-Analysis-Guide.md` |
| environment setup | `docs/Prerequisites.md` |
| full orchestration walkthrough with a designed sample | `docs/workflows/workflows-and-pipelines.md` |
| deepest dive, RAW data per stage | `docs/workflows/full-trip-service-sync.md` |
| deepest dive, the Windows box (Sandboxie/Sysmon) | `docs/workflows/full-trip-windows.md` |
| tools/projects this is built on | `docs/references.md` |

### Subsystem deep-dives

One doc per package; this map links them and says how they fit.

| Area | Docs |
|---|---|
| Orchestration | [pipeline](cli/pipeline.md) · [stages](cli/stages.md) · [verdict](cli/verdict.md) · [entry/modes](cli/entry.md) · [engine](core/engine.md) · [cache](core/analysis-cache.md) |
| Static analysis | [parsers](analysis/static/parsers.md) · [entropy](analysis/static/entropy.md) · [decoders](analysis/static/decoders.md) · [YARA](analysis/static/yara.md) · [IoC](analysis/static/ioc-extractor.md) · [OS detect](analysis/static/detect-os.md) · [documents](analysis/static/document-analyzer.md) · [packers](analysis/static/packers.md) |
| Reputation / cloud | [VirusTotal](osint/virustotal.md) · [Hybrid Analysis](analysis/dynamic/hybrid-analysis.md) |
| Sandbox / confinement | [overview](sandbox/sandbox.md) · [policy](sandbox/policy.md) · [backends](sandbox/backends.md) · [filesystem](sandbox/filesystem.md) · [seccomp](sandbox/seccomp.md) · [limits](sandbox/limits.md) · [Windows box](sandbox/windows.md) · [privileged helper](sandbox/helper.md) |
| Monitoring / evidence | [monitor contract](monitoring/monitoring.md) · [user plugins](monitoring/plugins.md) · [eBPF tracer](monitoring/ebpf.md) |
| Rust core | [engine + Py↔Rust boundary](rust/rust-engine.md) |
| App boxes & daemon | [app boxes](appbox/app-boxes.md) · [daemon + background worker](daemon/daemon.md) |
| AI | [verdict writer](ai/ai.md) · [investigation](ai/investigation.md) |
| Interfaces | [GUI](gui/gui.md) · [human gate](security/human-gate.md) |
| Config | [configs (tunable) + constants (ABI)](config/configs.md) · [user settings](config/settings.md) |
| Examples / recipes | [overview](examples/README.md) · [app-box profiles](examples/app-box-profiles.md) · [detonation policies](examples/detonation-policies.md) · [settings](examples/settings.md) · [custom monitors](examples/custom-monitors.md) · [daemon & jobs](examples/daemon-and-jobs.md) |
| Cross-cutting | [utils](utils/utils.md) · [security audit log](security/audit.md) · [testing](testing.md) |

---

## Package map

```
corebytes/                         (Python application — owns every decision)
├── ai/                local Ollama verdict writer (never the decider);
│                      ai.py phrases the verdict, investigation.py assists a dig
├── analysis/
│   ├── rust_engine.py the Python↔Rust loader + version gate (fail-closed)
│   ├── static/        offline scanner: OS detect, ELF/PE parsers, entropy,
│   │                  YARA, decoder pipeline, IoC extraction, confined UPX
│   │                  unpacker, document inspection (PDF/OOXML/OLE/RTF — hints)
│   └── dynamic/       Hybrid Analysis (Falcon Sandbox) cloud client
├── appbox/            persistent, profile-defined sandboxes for everyday apps
│                      (profile loader, Linux/Windows backends, gated launcher,
│                      status registry, advisory preflight)
├── cli/               mode dispatch (entry.py: gui/daemon/helper/run or the
│                      default analysis CLI), pipeline orchestration, verdict
│                      rules, and the subcommands (--ps, --profiles, settings …)
├── config/            central tuning (configs.py) + fixed ABI (constants.py)
│                      + the user settings override layer (settings.py)
├── core/              the Engine and the analysis cache
├── daemon/            unprivileged per-user triage service (watch → static
│                      triage → notify; never detonates, never decides)
├── gui/               PySide6 shell + tabs/ (a view over the same services)
├── osint/             VirusTotal client
├── monitoring/        runtime detector package (Monitor contract, per-OS
│                      signal tables, honeypot, user plugins, eBPF monitor)
├── sandbox/           the offline detonation stack, dispatched to the platform
│                      folder matching DetectOS (linux/ bwrap+seccomp, windows/
│                      Sandboxie+Sysmon+cb_box_launcher); background worker;
│                      helper_client (talks to the privileged Rust helper)
├── security/          the human gate
└── utils/             hashing, JSON formatting, network probe

rust/                              (Rust core — reads hostile bytes / the OS boundary)
├── corebytes_schema/       versioned serde fact types shared with Python
├── corebytes_engine/       PyO3 extension: parsers, entropy, strings/IoC, YARA-X
├── corebytes_helper/        privileged fixed-menu helper (cgroups/limits)
├── corebytes_box_launcher/  Windows minimal-env box launcher (plain cargo bin)
└── corebytes_ebpf/          aya eBPF tracer (nightly; excluded from the workspace)
profiles/                          declarative app-box profiles (TOML): linux/ + windows/
```

Both platform backends are live: `corebytes/sandbox/linux/` (bubblewrap +
seccomp + cgroups, strace evidence) and `corebytes/sandbox/windows/`
(Sandboxie-Plus + Sysmon + the `cb_box_launcher` minimal-env launcher —
see [`docs/sandbox/windows.md`](sandbox/windows.md)). `SandboxHandler` answers
exit code `-2` only for an OS with no branch (e.g. macOS). The
`corebytes/monitoring/` package pairs with each: the Linux syscall tables and
the Windows Sysmon tables both drive the shared `SignalMonitor`.

## Three orchestrators, one per layer

| Orchestrator | Module | Owns |
|---|---|---|
| pipeline orchestrator | `cli/pipeline.py` | which stages run, in which order, what is remembered |
| engine orchestrator | `core/engine.py` | which analysers a stage executes and their result shape |
| sandbox orchestrator | `sandbox/handler.py` → explicit platform branch → `linux/sandbox.py` or `windows/sandbox.py` | the side-effectful part: the confined detonation |

The rule all three share: **only observed behaviour or network reputation
decides "malicious" — static suspicion never blocks by itself.** The model
(`ai/ai.py`) never owns the decision either; `cli/verdict.py` computes the
required sentence and forces it onto the model's prose.

### How a scan flows through the three layers

```mermaid
flowchart TD
  F[sample file] --> PIPE["cli/pipeline.py<br/>stage order + cache"]
  PIPE --> CACHE{"analysis-cache.json<br/>SHA256 hit?"}
  CACHE -->|hit| VERD
  CACHE -->|miss| ENG["core/engine.py<br/>static stage"]
  ENG --> RUST["corebytes_engine (Rust)<br/>entropy / parsers / YARA / IoC"]
  ENG --> PYAN["Python analysers<br/>Unicorn decoder, oletools doc"]
  RUST --> FACTS[(facts + trusted markers)]
  PYAN --> FACTS
  FACTS --> GATE["security/ human gate<br/>(interactive, no auto-yes)"]
  GATE -->|approved| SB["sandbox/handler.py<br/>→ Linux bwrap / Windows Sandboxie"]
  SB --> MON["monitoring/<br/>trusted runtime findings"]
  MON --> FACTS2[(runtime evidence)]
  FACTS2 --> VERD["cli/verdict.py<br/>computes the required verdict"]
  FACTS --> VERD
  OSINT["osint/ VirusTotal •<br/>analysis/dynamic Hybrid Analysis<br/>(opt-in)"] --> VERD
  VERD --> AI["ai/ai.py (Ollama)<br/>phrases the verdict, never decides"]
  AI --> OUT[report]
```

Static suspicion feeds the human and gives a detonation context, but only
runtime monitor findings, network reputation, and the two trusted static
scanners (YARA, document execution-indicator) move the verdict — the arrows into
`cli/verdict.py` carry *facts*; the arrow out of it to the AI carries a decision
the model may only rephrase.

## The native engine (Python ↔ Rust)

> Deep dive: [`docs/rust/rust-engine.md`](rust/rust-engine.md) — the full crate
> map, the PyO3 function surface, the schema and the version gate.

The static analysers run in a compiled Rust extension, `corebytes_engine`
(PyO3), for speed; everything that decides — pipeline, verdict rules, policy,
the human gate, the AI — stays in Python. The boundary is deliberately coarse:
one call per analyser takes bytes or a path and returns a plain dict built from
a versioned `corebytes_schema` type. Python checks the `schema_version`, and a
mismatch — like a Rust panic or parse error — is treated as a parse error and
**fails closed** (CLAUDE.md invariants 8, 9). The engine returns *facts only*;
it never computes a verdict, picks a policy or sets a trusted marker.

```mermaid
flowchart LR
  subgraph PY["Python — owns every decision"]
    A["analysis/*.py analyser"] --> FB["run_with_engine_fallback"]
    FB -->|engine path| CALL
    FB -->|fallback| PYIMPL["pure-Python impl<br/>(parity reference)"]
    CHK["check schema_version"] --> DEC["pipeline → verdict → gate → AI"]
  end
  subgraph RS["Rust — reads hostile bytes, returns facts"]
    CALL["pyfunction<br/>bytes/path in"] --> SCHEMA["corebytes_schema type<br/>(serde, schema_version)"]
  end
  SCHEMA -->|plain dict| CHK
  PYIMPL --> DEC
  CHK -.->|version mismatch /<br/>panic / parse error| FAILCLOSED["treated as parse error<br/>→ fail closed (inv. 8, 9)"]
```

A missing or broken engine means *slower*, never a wrong or missing result.

The engine is **optional**. Each ported analyser keeps its pure-Python
implementation as both the parity reference and a runtime fallback:
`analysis/rust_engine.run_with_engine_fallback(engine_call, python_call, *,
context, reraise=())` runs the engine, re-raises a small set of *contract*
exceptions (so e.g. a genuinely malformed PE is still rejected, not silently
"clean"), and on any other error logs and falls back to the Python path. A
missing or broken engine therefore means *slower*, never a wrong or missing
result. `corebytes --engine-info` reports which path is active.

| Analyser | Engine entry | Fallback / parity reference |
|---|---|---|
| entropy | `shannon_entropy` | pure-Python per-byte loop |
| OS detect | `detect_os_format` | pure-Python magic-byte classifier |
| IoC extraction | `IocScanner` (patterns passed from `configs.py`) | `_extract_python` |
| ELF parse | `parse_elf` (goblin) | `_parse_python` (lief) |
| PE parse + imphash/overlay/Authenticode | `parse_pe` (goblin) | `_parse_python` (pefile) |
| YARA | `YaraScanner` (YARA-X) | `_scan_python` (yara-python) |
| math / format decoders | `math_decode` / `format_decode` | `_decode_python` |

The Unicorn decoder and the document analyser (oletools) stay in Python (no
speed win / no mature Rust option). Parser-byte parsing is verified against the
Python reference in `tests/parity/` and timed in `benchmarks/`; the Rust work
lives on the `refactor/corebytes-2.0` branch.

## The privileged helper (Phase 2, Rust)

> Deep dive: [`docs/sandbox/helper.md`](sandbox/helper.md) — the typed-op menu,
> the `SO_PEERCRED` caller check and the fail-closed Python client.

The helper is the only component that will ever run as root. Invariant 11 makes
it **a fixed menu, not a shell**: it accepts only the typed operations defined in
`corebytes_schema::helper` and never builds a command line from caller or sample
input. The menu is versioned independently of the fact schema
(`HELPER_PROTOCOL_VERSION`); the wire format is one JSON object per message over
a local socket / named pipe. The read-only operations are `version`, `ping` and
`status`; the state-changing ones are `start_sandbox`, `stop_sandbox` and
`set_limits` (each taking a validated instance id and bounded cgroup limits).

`corebytes_helper::handle` is the unprivileged front door and the single thing
the fuzzer (`corebytes_helper/fuzz`) exercises: it **size-bounds**, **parses**
(`serde` with `deny_unknown_fields` and a closed operation-tag set — an unknown
field or op is a parse error), **validates** (an allowlist instance id that can
hold no path separator or metacharacter, and resource limits clamped to a hard
range), then **dispatches**. It never panics on any input and always returns a
well-formed response.

There are two dispatchers over that one front door. `handle` *refuses* every
state-changing op (it is the default `corebytes-helper` stdin binary and the
fuzz target, so the surface that runs unprivileged can never execute). A
`Dispatcher` shares the identical parse/validate steps but **executes**: its
`sandbox::SandboxManager` creates one cgroup v2 directory per instance under a
delegated base and writes `memory.max` / `pids.max` / `cpu.max` from the bounded
limits. A Rust error maps to a typed error outcome and leaves the system as it
found it (invariant 8); nothing is ever built from caller input beyond the fixed
operation tag.

Only `corebytes-helper --serve` builds a `Dispatcher`. It runs as root, binds a
local Unix socket and answers one request per connection. **The trust decision
is `SO_PEERCRED`**: the caller's uid is read from the kernel (not from the
message — a sample cannot forge it) and checked against an allowlist; an
unauthorised caller is refused before the request is parsed. Two further guards
back it: a start-time check that refuses to run privileged from a non-root-owned
or writable binary, and a socket mode of `0660`. Every served command is logged.
The Python side talks to it through `sandbox/helper_client.py`'s `HelperClient`,
which **fails closed** on any transport error, protocol-version mismatch,
refusal or error (invariants 8, 9) — a caller that cannot get a clean success
must refuse to run the sample, never fall back to unconfined. The systemd unit,
config template and opt-in installer live in `packaging/linux/` and
`installers/install_corebytes_helper.sh`. polkit is deliberately not used (a
static uid allowlist replaces it); the Windows service + named-pipe transport is
still to come.

## The daemon (Phase 2, Python)

> Deep dive: [`docs/daemon/daemon.md`](daemon/daemon.md) — the watch→triage→
> notify loop, the `--background` detonation worker and `--ps` read-back.

`corebytes daemon` is the **unprivileged** per-user background service
(`corebytes/daemon/`). It polls the configured folders (default `~/Downloads`)
for new files and runs a **static-only triage** on each, then surfaces the
result as a desktop notification — the human still runs the full analysis and
the sandbox detonation from the GUI or CLI. It reuses the shared services rather
than reimplementing anything (invariant 6): the same `Engine` static stage and
the same `cli.verdict.required_verdict` rule, called with no OSINT or dynamic
input, so **only a trusted static scanner can flag a file** (invariant 5) and
the daemon **never detonates (invariant 2) and never touches the network
(invariant 10)**.

The pieces: `watcher.py` (a dependency-free polling watcher that skips symlinks
and in-progress downloads), `triage.py` (hash → cache/​size check → static stage
→ verdict; fails closed to *needs attention*, never "clean"), `seen.py` (a small
persistent digest set, kept separate from the analysis cache so the daemon never
writes a partial entry into the pipeline's schema), `notify.py` (best-effort
`notify-send`, logged otherwise) and `service.py` (the run loop, baselining the
folders at start and shutting down cleanly on SIGTERM/SIGINT). A static-clean
triage is reported as "no red flags", never "safe": it is a hint, not proof, so
the notification always points back at the sandbox. The systemd user unit that
starts the daemon, and richer scheduling, are later steps.

## App boxes (Phase 3, Python + the helper)

> Deep dive: [`docs/appbox/app-boxes.md`](appbox/app-boxes.md) — the TOML profile
> schema, the gated launch pipeline and the launched-vs-tested registry states.

An app box runs an everyday app (Spotify, Obsidian) in a persistent,
profile-defined sandbox. The package `corebytes/appbox/` owns the Python side:

- **Profiles are data** (`profile.py`). A TOML profile declares the binary,
  path bindings, network stance, devices, D-Bus names, limits and display
  policy; `load_profile` validates and resolves all of it and **fails closed**
  on anything it cannot make safe (an unknown key, a bad name, a relative or
  `..` path, an out-of-range limit). It never launches anything.
- **Two states, never conflated** (`registry.py`). A box tracks *launched* and
  *isolation-tested* as independent facts (§9); a launch never implies the box
  was verified to confine.
- **The backend is the confinement** (`backend_linux.py`). `build_bwrap_command`
  turns a profile into a locked-down bubblewrap argv — `--unshare-all`,
  `--cap-drop ALL`, a read-only system view, a private `/home/<name>` over a
  `/home` tmpfs so no real home leaks, and network/devices/display only when the
  profile asks. It is argv-pinned by tests, mirroring the malware backend.
- **The launcher ties it together** (`launcher.py`, `corebytes run --profile`).
  It builds the argv first (fail-closed before any state), asks the helper to
  create the cgroup, then spawns the box's top process **gated**: it execs
  `/bin/sh`, which blocks on a one-shot FIFO before it execs bubblewrap. With the
  pid in hand the launcher asks the helper to migrate it into the cgroup
  (`attach_process`), and only then releases the gate — so bubblewrap and every
  child it forks are capped from the first instruction. Resource caps are the
  helper's cgroup v2 limits, never bubblewrap's. If the helper is unreachable or
  refuses, the app is **not** run (invariants 8, 9); any later failure tears the
  cgroup down and, if the gate was never released, the app never runs at all.

  Why the *helper* does the migration, not the child: cgroup v2 forbids an
  unprivileged process from moving a task across the hierarchy (from `user.slice`
  into the box's cgroup under `corebytes.slice`) without write access to their
  common ancestor, the root cgroup — which the box user does not have.
  Delegating the box cgroup to the user is necessary but not sufficient. The root
  helper performs the move, but only after confirming the pid belongs to the
  calling uid (read from the kernel's `/proc/<pid>` record, never the request).

**Host requirement (Linux).** On a kernel that caps-strips unprivileged user
namespaces — notably Ubuntu 23.10+ with `kernel.apparmor_restrict_unprivileged_
userns=1` and no bubblewrap AppArmor profile — bubblewrap cannot map uids or
bring up an isolated network, so a box fails to start (fail-closed: the app is
never run unconfined). Such a host needs the distro's bubblewrap AppArmor profile
installed, the restriction relaxed, or (a later phase) the privileged helper to
set the namespaces up. The malware-detonation backend sidesteps this today by
sharing the host network namespace (`--share-net`). An **advisory preflight**
(`preflight.py`) detects this case and prints the real cause and the fix before
the launch, instead of leaving the user with bubblewrap's raw "Permission
denied"; it is advisory only — it never blocks a launch, because a setup it
cannot detect (a setuid bwrap, a bwrap AppArmor profile) may still work, and the
containment guarantee stays with bubblewrap and the helper.

**Shipped profiles.** `profiles/linux/` carries a growing set of least-privilege
official profiles (Spotify, Obsidian, VLC, Firefox, Discord, Steam, GIMP). Each
grants only what the app needs — e.g. GIMP and Obsidian are network-off, the
browser keeps its whole profile inside the box home — and a test builds a real
bwrap command from every shipped profile so an over-grant is caught before any VM.
A profile that opts into X11 (`display.allow_x11`) draws a launch-time warning,
because an X11 client in the box can read other windows' pixels and keystrokes;
Wayland is preferred and the warning never blocks the launch.

**Not supported: kernel-level anti-cheat.** Games that ship a kernel anti-cheat
driver (Easy Anti-Cheat, BattlEye, Vanguard, …) deliberately refuse to run
inside a sandbox, and CoreBytes will not weaken the box to satisfy one — such a
driver wants *more* privilege than the host, which is the opposite of what an app
box is for. These titles are documented as unsupported rather than given an
"easier", unconfined path (CLAUDE.md §9).

**Windows app boxes (in progress).** The cross-platform plan keeps one shape:
shared Python (profile, registry, launcher contract, fail-closed rules), an
OS-specific backend and an OS-specific privileged helper. `backend_windows.py`
is the first brick — a pure translation layer that turns a profile into a
**persistent Sandboxie-Plus box** (no AutoDelete; `DropAdminRights`; a
`NetworkAccess` wall when the profile is network-off; `OpenFilePath`/`ReadFilePath`
grants for the paths the profile declares) plus the **Job Object** limits
(`job_object_limits`, the twin of the Linux `helper_limits`). The mapping is
deliberately one-to-one with Linux: Sandboxie box ↔ bubblewrap namespaces, Job
Object ↔ cgroup, WFP wall ↔ isolated netns, `DropAdminRights` ↔ cap-drop. Still
to build (lab-bound, FlareVM): the privileged **Windows helper service** (a named
pipe with a caller-SID check — the twin of the Linux `SO_PEERCRED` helper) that
assigns the Job Object, and the launcher dispatch that writes the box section and
starts the app. Like every backend it is lab-validated before any merge (§7).

Still to come on Linux: a Landlock layer, a network-allowlist proxy, D-Bus proxy
wiring, and the GUI tab (CLI parity, invariant 6). Real isolation is lab-validated
before any merge (§7).

## Crossing data structures

| Structure | Where you meet it | Note |
|---|---|---|
| `IOCResult(...)` | static panels | nine indicator lists of one decoded version: `ips, urls, domains, ports, socket_structures, dlls, apis, file_paths, commands` |
| `SectionInfo` | `elf_analyzer` / `pefile_analyzer` | name, data, size, entropy, virtual address, raw offset, executable flag |
| `Policy` | `sandbox/linux/policy.py` | the single source of truth for the detonation layers |
| `SandboxResult` | `linux/sandbox.py` | exit code, `timed_out`, `stopped`, duration, backend, limits, seccomp, output |
| cache entry | `~/.corebytes/analysis-cache.json` | digest → stages covered, condensed facts, `blocked` flag |
