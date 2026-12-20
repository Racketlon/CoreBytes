# Windows detonation internals (Sandboxie-Plus + Sysmon)

This page is the deep dive the [sandbox overview](sandbox.md) links to: how a PE
sample is detonated on Windows, how the box is built, how the sample is launched
with a scrubbed environment, and how CoreBytes watches the run. It is the Windows
twin of the Linux bubblewrap stack — same promise (**near-100 % containment,
never 100 %**), different mechanism.

- Code: `src/corebytes/sandbox/windows/` (`sandbox.py`, `box.py`, `policy.py`,
  `spawn_env.py`, `sysmon.py`, `hidden.py`) + `rust/corebytes_box_launcher/`.
- Config: `config/configs.py` (`SANDBOXIE_*`, tunable) and `config/constants.py`
  (`BOX_PREFIX`, `WINDOWS_BOX_LAUNCHER_NAME`, fixed).

> **Why Windows is different from Linux.** bubblewrap builds a box from an
> *allowlist*: nothing is in the box unless CoreBytes binds it, and `--clearenv`
> starts the environment empty. Sandboxie is the opposite — a box sees the whole
> host filesystem and registry *by default* (reads pass through, writes are
> virtualised into a copy folder), and a boxed process inherits an environment
> rebuilt partly from the launcher and partly from the registry. So on Windows
> the work is **subtractive**: close what must not be read, and scrub what must
> not be inherited. Three distinct leaks had to be closed (see
> [The three leaks](#the-three-secret--identity-leaks-and-how-each-is-closed)).

---

## 1. End-to-end flow

```mermaid
flowchart TD
  A["WindowsSandbox.run(path, argv, policy)"] --> B["resolve_policy()<br/>.trusted marker or fail-closed to detonate"]
  B --> C["box.box_name(path)<br/>deterministic corebytes_<hash>"]
  C --> D["box.ensure_box(...)<br/>write/repair the Sandboxie.ini section + /reload"]
  D --> E["stage cb_box_launcher.exe<br/>beside the sample (fail closed)"]
  E --> F["box.build_start_command(...)<br/>Start.exe /box /silent launcher --set… -- sample argv"]
  F --> G["subprocess.Popen(command,<br/>env=sandbox_spawn_env())"]
  G --> H["_run_watched loop"]
  H --> I{launch detected<br/>within window?}
  I -->|no| J["SandboxLaunchError<br/>(fail closed, never 'clean')"]
  I -->|yes| K["poll: Sysmon trace + /listpids"]
  K --> L{stop reason}
  L -->|monitor finding| M["box /terminate"]
  L -->|wall-clock timeout| M
  L -->|box empty| N["run finished"]
  M --> N
  N --> O["delete_box_contents + remove staged launcher"]
  O --> P[(SandboxResult)]
```

Every step is in `_run_watched` (`sandbox/windows/sandbox.py`). The two
module-level helpers it leans on are `_make_tail` (builds the Sysmon ancestry
filter) and the box functions in `box.py`.

---

## 2. Policy resolution — fail closed

`resolve_policy()` turns the sample and its companions into a `Policy`
(`name`, `offline`, `drop_admin`, `timeout`, `trace`, …). The security rule is
**invariant 8 (fail closed)**:

- A sample is clamped to the hardest policy (`detonate`) unless a trusted
  `.trusted` marker says otherwise. An *unmarked companion* next to the sample is
  clamped to `detonate` too — a sample cannot smuggle in a softer policy for a
  file it drops. This is the Windows enforcement of the same `.trusted` rule
  Linux uses.
- The sample never chooses its own policy, and there is no "run without asking"
  path (invariants 1 and 2). The human gate decides to detonate; the policy only
  decides *how hard* the box is.

---

## 3. Box construction — `box.ensure_box(...)`

The box is a named section in `Sandboxie.ini`, written host-side and activated
with `Start.exe /reload`. `box_name(path)` derives a deterministic, charset-safe
name `corebytes_<stem>_<hash>` (the driver's ini parser allows only
`[A-Za-z0-9_]` in a section name, so a hyphen anywhere breaks *every* launch —
see `BOX_PREFIX`/`BOX_NAME_MAX`).

```mermaid
flowchart LR
  subgraph Section["[corebytes_<hash>] — a detonate box"]
    direction TB
    EN["Enabled=y"]
    NA["NetworkAccess=*,Block<br/>(offline policy)"]
    AD["AutoDelete=y<br/>(disposable box)"]
    DA["DropAdminRights=y<br/>(detonate default)"]
    CF["ClosedFilePath=… × N<br/>profile folders, .corebytes,<br/>ProgramData, Program Files"]
    RL["ReadFilePath=&lt;sample parent&gt;<br/>(re-opened read-only)"]
  end
```

Key settings and *why*:

| Setting | Purpose |
|---|---|
| `Enabled=y` | without it the driver rejects the box ("Invalid box name parameter") at every launch; `ensure_box` repairs a legacy section that lacks it. |
| `NetworkAccess=*,Block` | the offline wall for a no-network policy. It is a user-mode hook a determined sample can skip, so it is **belt, not armour** — the real network claim is "no route was granted", and reputation lookups are a separate, opt-in switch (invariant 10). |
| `AutoDelete=y` | the box is disposable (`/tmpfs`-style): its copy folder is wiped when the last process exits. (This is why post-hoc file checks race — see the lab notes.) |
| `DropAdminRights=y` | the detonate default: the boxed sample loses its admin token. The value is the *policy's*, not a global — an app policy and a detonate policy can differ. |
| `ClosedFilePath=…` | the subtractive core (section 5). |
| `ReadFilePath=<parent>` | re-opens the sample's own folder **read-only** so the binary can load (Sandboxie cannot *execute* a binary under a `ClosedFilePath`), while writes there stay blocked. Never a writable `OpenFilePath`. |

`ensure_box` also plants honeypot decoys and, where available, a WFP (Windows
Filtering Platform) layer behind the user-mode `NetworkAccess` block. A box that
already exists is *repaired* (Enabled/DropAdminRights/NetworkAccess/sample-grant
reconciled) rather than rebuilt.

---

## 4. Launch — the minimal-environment launcher

The sample is **not** launched directly. Sandboxie rebuilds a *directly launched*
process's environment from the registry (`HKLM` and `HKCU\Environment`), and on
an analyst's host those values name the analyst (`PATH` tool dirs, `OneDrive`,
`PSModulePath`). So CoreBytes launches a tiny Rust binary,
`cb_box_launcher.exe` (`rust/corebytes_box_launcher`), as the box target; it
clears the environment Sandboxie handed it and re-execs the real sample with only
an explicit, identity-free block.

```mermaid
sequenceDiagram
  participant CB as CoreBytes (host)
  participant SE as spawn_env.py
  participant ST as Start.exe (host)
  participant BX as Sandboxie box
  participant LN as cb_box_launcher (in box)
  participant SA as sample (in box)

  CB->>SE: sandbox_spawn_env()  (allowlist dict)
  SE-->>CB: {SystemRoot, windir, PATH(fixed), …}
  CB->>SE: launcher_env_args()  → ["--set K=V", …]
  CB->>CB: stage launcher beside the sample
  CB->>ST: Popen(Start.exe /box /silent launcher --set… -- sample argv,<br/>env=sandbox_spawn_env())
  Note over CB,ST: layer 1 — Start.exe never even holds the secrets
  ST->>BX: launch launcher as the box target
  BX->>LN: start (env = registry rebuild, identity-bearing)
  Note over LN: layer 2 — env_clear() discards that
  LN->>SA: CreateProcess(sample, env = the --set allowlist)
  Note over SA: no registry injection on a child →<br/>sample sees ONLY the allowlist
  SA-->>LN: exit code
  LN-->>BX: mirror exit code
```

Two defence layers, independent:

1. **`env=sandbox_spawn_env()`** on the `Popen` (committed first): a default-deny
   allowlist environment — `SystemRoot`/`windir`, a *fixed* system `PATH` built
   from `SystemRoot` (never the host's user-bearing one), `COMSPEC`/`PATHEXT`/`OS`,
   a neutral `TEMP`/`TMP` under the Windows root, and machine/OS facts
   (`PROCESSOR_*`, `ProgramFiles*`, `PUBLIC`, …). So `Start.exe` and the whole box
   process tree never *hold* CoreBytes' API keys.

2. **The launcher** closes the registry-rebuild residual: it `env_clear()`s and
   re-execs the sample with the same allowlist, passed on the command line by
   `launcher_env_args()` as `--set NAME=VALUE` pairs. The policy lives *only* in
   `spawn_env.py`; the launcher hard-codes nothing (CLAUDE.md Rust rule). The
   values travel on the command line because the launcher cannot read them from
   its own (replaced) environment, and because Sandboxie does not rewrite a
   command line.

Why a compiled launcher and not a `cmd` wrapper: a `cmd` intermediary **cannot
run the sample at all** in a `ClosedFilePath`-hardened detonate box (verified on
the guest); only Start.exe's *direct* launch target runs there, and a child it
spawns with an explicit env block escapes the registry rebuild.

Placement and safety (`_run_watched` + `build_start_command`):

- The launcher ships inside the package (`sandbox/windows/bin/cb_box_launcher.exe`,
  a git-ignored build artifact; see CLAUDE.md §4) and is **copied beside the
  sample** per run — the sample's parent is already `ReadFilePath`'d, so the
  launcher there is executable with no extra box config.
- It **fails closed**: if the launcher cannot be staged, the run raises
  `SandboxLaunchError` rather than falling back to a direct, un-scrubbed launch.
- It **never overwrites the sample**: a sample that happens to share the
  launcher's name is staged under a reserved alternate.
- It is removed in the run's `finally`, alongside the output folder.
- `build_start_command` puts the launcher's own `--set` args before a `--`
  separator, so a sample argument can never be read as a launcher option.

The launcher itself (`rust/corebytes_box_launcher`, `#![forbid(unsafe_code)]`) is
a fixed, dumb mechanism: parse `--set NAME=VALUE … -- program args`, `env_clear`,
set exactly what was passed, run exactly the program that was passed, mirror its
exit code. Parse/spawn failures use dedicated non-zero exit codes so a launcher
misuse is never read as a clean sample run.

---

## 5. Filesystem & disk model — the subtractive closures

Sandboxie shows the host filesystem read-only through the box by default, so the
detonate box must **close** what a sample must not read, and re-open only the
sample's own folder.

```mermaid
flowchart TD
  subgraph Host["host filesystem (read-through by default)"]
    direction TB
    UD["Downloads / Documents / Desktop /<br/>Pictures / Videos / Music / AppData"]
    SK[".ssh / .aws  (credentials)"]
    CBH[".corebytes  (.env API keys, cache,<br/>policies, registry)"]
    PD["ProgramData / Program Files(x86)"]
    SP["&lt;sample parent&gt;"]
  end
  UD -->|ClosedFilePath| CL[blocked in box]
  SK -->|ClosedFilePath| CL
  CBH -->|ClosedFilePath| CL
  PD -->|ClosedFilePath| CL
  SP -->|ReadFilePath| RO[read-only in box:<br/>sample + launcher load,<br/>writes blocked]
```

- `SANDBOXIE_CLOSED_PROFILE_PATHS` (config) lists the home-relative folders a
  detonate run closes: the user's data folders, `.ssh`, `.aws`, and
  **`.corebytes`** — because `~/.corebytes/.env` holds the VirusTotal / Hybrid
  Analysis API keys. Without closing it a sample could read the operator's keys
  with a plain `fopen` (invariant 10). These closures are added **only** for
  `intent == "detonate"`; app/browser boxes keep the normal box view (their data
  lives under `~/.corebytes/boxes`, which a detonate run never needs).
- The sample's own parent is never closed (that would deny execution); it is
  re-opened read-only with `ReadFilePath`, and the launcher rides there too.
- Writes anywhere are virtualised into the box copy folder
  (`C:\Sandbox\<user>\<box>\drive\C\…`) and wiped by `AutoDelete`.

---

## 6. The watch loop & launch oracle — `_run_watched`

Windows has no `select()` over pipes, and Sandboxie's `/wait` wedges on the
benchmark build (the boxed process then never even starts), so the loop runs on a
fixed cadence (`SANDBOXIE_POLL_SECONDS`) and replaces the wait oracle with two
independent signals:

```mermaid
flowchart TD
  S[launch returns] --> W{within<br/>SANDBOXIE_LAUNCH_WINDOW_SECONDS}
  W --> O1[Sysmon trace grew?]
  W --> O2["list_box_pids(sample_only) non-empty?"]
  O1 -->|either true| START[saw_start = true]
  O2 -->|either true| START
  W -->|neither, window elapsed| FAIL["launch_failed →<br/>SandboxLaunchError (fail closed)"]
  START --> LOOP[poll every SANDBOXIE_POLL_SECONDS]
  LOOP --> C1[monitor.scan(trace) finding?]
  LOOP --> C2[wall-clock timeout?]
  LOOP --> C3[box empty? run finished]
  C1 -->|yes| KILL[box /terminate]
  C2 -->|yes| KILL
  C3 -->|yes| END[assemble SandboxResult]
  KILL --> END
```

- **`saw_start`** fires if the Sysmon trace grew *or* `list_box_pids(sample_only=True)`
  returns pids. The launcher appears as a box pid immediately (it is not in
  `SANDBOXIE_INFRA_EXACT`/`_PREFIXES`), so a run is detected early; the sample's
  own process-create then grows the trace.
- **`launch_failed`** (no signal within the window) → `SandboxLaunchError`, so
  "the box refused the launch" is never silently reported as a clean run. The
  public entry point (`run_sandbox`) catches it and writes the trusted
  `inconclusive_marker()` line into `last_output`, so the CLI/GUI verdict layer
  reads the run as **inconclusive, never clean** (fail closed; see
  `docs/cli/pipeline.md`).
- **box empty** (`/listpids` returns no sample pids) ends the run — but only
  after `SANDBOXIE_EMPTY_BOX_READS` (2) **consecutive** empty reads. `/listpids`
  is reliable yet not the sole liveness oracle: a lone empty probe can be a
  Sandboxie timing blip while the sample still runs, and ending on one read
  could cut a detonation short. The Sysmon trace stream and the policy deadline
  remain independent backstops.

### Elevation is required — and checked

`run()` calls `_is_elevated()` and raises a clear `SandboxLaunchError` **before
any box is configured** when the process lacks an administrator token: writing
the machine-wide `Sandboxie.ini`, installing the offline box's global WFP
network wall and reading the Sysmon channel all need admin, and a half-built or
absent box would confine the sample less than its policy promises (invariants 1
and 8). Through `run_sandbox` this refusal becomes an inconclusive verdict whose
reason tells the user to relaunch CoreBytes as administrator — never a clean
one. The check is a no-op off Windows and fail-safe when it cannot run (the box
configuration then still fails closed on its own).

---

## 7. Evidence — the Sysmon ancestry filter (`sysmon.py`)

The trusted evidence stream is Sysmon, **not** the sample's console (Start.exe
does not proxy a boxed console app's stdout, so `SandboxResult.output` is usually
empty on Windows). `SysmonTrace._focus()` keeps the stream to the sample's own
process subtree:

```mermaid
flowchart TD
  EV[Sysmon event] --> T{"event_id == 1<br/>(process create)?"}
  T -->|yes| PC{image in tree<br/>OR parent in tree?}
  PC -->|yes| ADD[admit + add image to tree]
  PC -->|no| DROP[ignore]
  T -->|no| INOT{image in tree?}
  INOT -->|yes| ADMIT[admit]
  INOT -->|no| DROP
```

- The tree is seeded with the sample's launch path **and** its Sandboxie
  copy-path spellings (`box.boxed_image_paths`), because Sandboxie copies an
  executable into the box before it runs and the kernel maps the image from the
  copy (`C:\Sandbox\<user>\<box>\Drive\<drive>\<original path>`).
- A trusted marker the engine attaches (never free text a sample can forge)
  drives the verdict (`__yara_verdict__`, `__document_verdict__`, and the
  monitor's own findings) — invariants 3 and 5.

---

## The three secret / identity leaks, and how each is closed

| # | Leak | Vector | Fix | PATCHED |
|---|---|---|---|---|
| 1 | API keys in the **inherited environment** | `Popen` had no `env=`, so `Start.exe` → box inherited CoreBytes' `os.environ` | `spawn_env.sandbox_spawn_env()` allowlist as `env=` | 6.7 |
| 2 | Analyst **identity** in the box env | Sandboxie rebuilds a directly launched process's env from the registry (PATH/OneDrive/…) | `cb_box_launcher` `env_clear()`s and re-execs the sample with the allowlist | 6.7 follow-up |
| 3 | API keys readable **off disk** | the box read through to `~/.corebytes/.env` | close `.corebytes` in `SANDBOXIE_CLOSED_PROFILE_PATHS` | 6.8 |

All three are validated on the lab guest (FlareVM) and pinned by tests
(`tests/sandbox/windows/`). Linux is unaffected by 1–3: bubblewrap `--clearenv`
and its bind allowlist never expose the operator's environment or `~/.corebytes`
to the box. See [`PATCHED.md`](../../PATCHED.md) for the full audit entries and
[`docs/workflows/full-trip-windows.md`](../workflows/full-trip-windows.md) for a
narrated run.
