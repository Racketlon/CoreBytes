# The daemon & the background detonation worker

This page covers the two detached, headless pieces of CoreBytes 2.0 and the hard
line between them. The **daemon** (`corebytes daemon`) is an unprivileged service
that watches download folders and runs a *static-only* triage on each new file,
then posts a desktop notification — it **never detonates and never decides a
verdict of its own**. The **background worker** (`corebytes --background <file>`,
`sandbox/background.py`) is the opposite end: it detaches a detonation the human
*already* asked for, under the full policy + monitor confinement, and reports
state through `meta.json` so `corebytes --ps` can read it back. They never meet:
the daemon hints; detonation stays separate and human-gated.

- Daemon code: `src/corebytes/daemon/` (`service.py`, `watcher.py`, `triage.py`,
  `notify.py`, `seen.py`, `config.py`).
- Worker code: `src/corebytes/sandbox/background.py`; spawn in
  `cli/stages.py::_spawn_background`; readout in `cli/ps.py`.
- Config: `config/configs.py` (`DAEMON_*`, tunable) and `config/constants.py`
  (`APPS_DIR`, `WORKER_ENV`, `TERMINAL_STATUSES`, fixed).

Related docs: [cli/pipeline.md](../cli/pipeline.md), [sandbox/sandbox.md](../sandbox/sandbox.md).

---

## 1. The daemon — what it is, and what it is *not*

The daemon is a normal user process (invariant 11: no privileged work lives
here). It polls `DAEMON_WATCH_FOLDERS` (default `~/Downloads`) and runs the
**same** shared services the CLI uses on each new file — the `Engine` static
stage and the `cli.verdict` rule — then surfaces the outcome as a notification.
It reuses, it never reimplements (invariant 6).

The daemon is deliberately boxed in by the §2 invariants, and a contributor must
keep it that way:

- **It never detonates** (invariant 2). Triage is static only; the human still
  runs the full analysis / sandbox detonation from the GUI or CLI. There is no
  flag that makes the daemon run a file.
- **Static suspicion alone never flags "malicious" (invariant 5).** `triage.py`
  calls `required_verdict(None, None, static_result)` — OSINT and dynamic inputs
  are `None`, so **only a trusted static scanner** (a YARA match, a document
  execution indicator) can produce the "do not run" sentence the daemon reads as
  `FLAGGED`. High entropy, a decoded string or a lone macro stay hints and do not
  flag.
- **It fails closed / soft (invariant 8).** Any parse or engine error resolves to
  `NEEDS_ATTENTION` — *never* "clean". A clean scan is announced as "no static
  red flags … detonate it in CoreBytes' sandbox before trusting it", never
  "safe": static clean is a hint, not proof (near-100 % containment, never 100 %).
- **No silent network (invariant 10).** Triage is local YARA / entropy / IoC
  only; VirusTotal and Hybrid Analysis stay opt-in and human-driven. The daemon
  only *reads* the watched folders and never writes into them.

### Start / stop

The daemon is one mode of the single executable, dispatched by `cli/entry.py`:

```bash
corebytes daemon      # runs in the foreground until signalled
```

It takes **no flags today** — `argv` after the `daemon` keyword is accepted for a
stable entry-point signature but unused; all tunables come from `configs.py`
(§4). `service.run` installs `SIGTERM`/`SIGINT` handlers that set a stop event
and let the loop exit cleanly, so it is safe to supervise under a **systemd user
unit** (`systemctl --user stop` sends `SIGTERM`). No daemon unit file ships in
the repo yet — only the separate `packaging/linux/corebytes-helper.service` for
the privileged helper — so a contributor wiring one up writes it against this
command and signal contract.

### The run loop

`service.run` builds the shared services **once** (one `Engine`, one
`AnalysisCache`, one `SeenStore`, one `FolderWatcher`), **baselines** the folders
with a throwaway first `poll()` (so existing files are *not* bulk-scanned — the
daemon reacts only to files that appear after it starts), then polls on the
clamped interval.

```mermaid
flowchart TD
  START["corebytes daemon"] --> INIT["build Engine + AnalysisCache +<br/>SeenStore + FolderWatcher"]
  INIT --> BASE["baseline poll()<br/>(record current files, triage none)"]
  BASE --> LOOP{"stop event set?<br/>(SIGTERM / SIGINT)"}
  LOOP -->|yes| END["log 'daemon stopped', exit 0"]
  LOOP -->|no| POLL["watcher.poll()<br/>new/changed regular files,<br/>one level deep, no symlinks"]
  POLL --> NEXT{"more files<br/>this pass?"}
  NEXT -->|no| WAIT["stop.wait(poll_interval)"]
  WAIT --> LOOP
  NEXT -->|yes| SKIP{"skip suffix<br/>(.part / .crdownload / …)?"}
  SKIP -->|yes| NEXT
  SKIP -->|no| TRIAGE["triage_file(): hash,<br/>static stage, verdict rule"]
  TRIAGE --> CACHED{"already in<br/>analysis cache?"}
  CACHED -->|yes| NEXT
  CACHED -->|no| SEEN{"digest in<br/>seen.json?"}
  SEEN -->|yes| NEXT
  SEEN -->|no| NOTIFY["notify-send: FLAGGED /<br/>CLEAN / NEEDS_ATTENTION /<br/>SKIPPED_LARGE"]
  NOTIFY --> MARK["seen.add(digest) → persist"]
  MARK --> NEXT
```

Details a contributor needs:

- **Polling, not inotify** (`watcher.py`). Each `poll()` compares every regular
  file's `(mtime, size)` against the previous pass and returns the changed ones.
  Polling keeps the daemon dependency-free and cross-platform; a new file is
  picked up within one `DAEMON_POLL_INTERVAL_SECONDS` (default 5 s, clamped to a
  `_MIN_POLL_SECONDS = 1.0` floor so a mis-set config can never busy-spin). The
  watcher checks `is_symlink()` **before** `is_file()`, so it never follows a
  link out of the watched folder, and it skips `DAEMON_SKIP_SUFFIXES`
  (`.part`, `.crdownload`, `.download`, `.tmp`) so an in-progress download is
  not triaged mid-write.
- **One triage per file, across restarts** (`seen.py`). After a file is
  announced, its SHA-256 goes into the `SeenStore`, persisted at
  `~/.corebytes/daemon/seen.json` (`DAEMON_SEEN_PATH`). This is the daemon's
  *own* tiny state, kept **deliberately separate** from the analysis cache — the
  daemon must never write a partial entry into the shared cache schema the
  pipeline owns (invariant 6). All of it is fail-soft: a missing or corrupt file
  reads as "seen nothing", a failed atomic write is logged and ignored. Losing
  it only risks a duplicate toast, never a wrong verdict.
- **Triage skips work the pipeline already did** (`triage.py`). If the exact
  bytes are already in the shared `analysis-cache.json`, the result is
  `ALREADY_ANALYSED` — no re-triage, no re-notify. A file above
  `DAEMON_MAX_TRIAGE_BYTES` (256 MiB) is `SKIPPED_LARGE` and left for a
  user-driven analysis, bounding the work one huge dropped file can cause.
- **Notification is best-effort** (`notify.py`). It uses `notify-send` when
  present (title and body passed as separate argv, never through a shell, so a
  crafted file name can't be read as an option); otherwise it logs. A notifier
  that errors never propagates — a background service must not die because a
  toast failed. The loop is resilient end to end: one unreadable or malformed
  file is logged and skipped, never fatal.

---

## 2. The background detonation worker

`corebytes --background <file>` is the detached counterpart to a foreground run.
It is **not** the daemon and shares no code with it: it detonates. What makes it
safe is that the human's own command *is* the decision — the worker only detaches
a run the user already chose (a sandboxed browser, a long-running server), and
the policy gate plus the output monitor remain the confinement.

### How `--background` differs from a normal run

In `cli/pipeline.py`, the `--background` branch **skips the analysis stages
entirely** (OSINT, static, dynamic, AI overview). Those stages exist to inform
the *front* decision of whether an unknown file may run at all; a deliberate
detached re-run of a file the user already decided on does not need them, so the
pipeline goes straight to the sandbox policy gate and the worker. Three
properties hold (verified in `pipeline.py` and `background.py`):

- **Once-flagged bytes still refuse to run.** The `blocked` cache entry is
  checked *before* the `--background` fast path is allowed to skip anything, and
  the worker re-checks it a second time in `run_worker` — because the detached
  worker is a non-interactive entry point (reached directly via `WORKER_ENV` in
  the frozen build) and must enforce the standing block itself. A file whose
  bytes already carry a malicious verdict writes `status="refused"` and exits
  non-zero; it is never detonated. Fail closed.
- **Nothing is written to the analysis cache.** A detached run has no verdict of
  its own until its findings are read back from `meta.json` / the log. The worker
  reads the cache (for the block) but never writes it.
- **It detaches only the detonation.** The host must be able to natively execute
  the file (`can_detonate`); otherwise `--background` is rejected with "nothing
  to run".

### Spawn, run, and the files it leaves

`cli/stages.py::_spawn_background` launches the worker as its **own session
leader** (`start_new_session=True`, `stdin=DEVNULL`, stdout/stderr → a
`spawn.stderr` file) so it survives the terminal. In a source checkout it runs
`python -m corebytes.sandbox.background`; in the frozen build it re-execs the
same binary with `WORKER_ENV=COREBYTES_WORKER=1` set, which `entry.py` detects
before any mode parsing and routes to `run_worker`. Arguments: `--file`, `--log`,
`--log-mode`, `--meta`, then `--` and the sample's own argv.

The worker owns its two files from its first breath, both keyed to the **sample
file name** (one app folder per instance timeline), under
`APPS_DIR` = `~/.corebytes/apps/<sample_name>/`:

- **`meta.json`** — the state registry, written atomically (tmp + replace) so a
  reader never sees a half-written file. Lifecycle `status` values:

  | status | meaning |
  |---|---|
  | `starting` | worker spawned, sandbox run not started yet |
  | `running` | sandboxed sample active |
  | `stopped` | the output monitor killed the run (malicious behaviour) |
  | `timedout` | the policy timeout ended the run |
  | `completed` | clean exit (code 0) |
  | `failed` | non-zero exit, or policy resolution failed |
  | `refused` | blocked bytes — never detonated |
  | `lost` | worker died without writing a final state (*derived* at read time) |

  `starting` is written **before** the sandbox is built, so even a failed policy
  resolution leaves an honest `failed` behind instead of a bare `lost`.
- **`background.log`** (`SANDBOX_BACKGROUND_LOG_NAME`) — the same evidence format
  as a foreground `--log` run: a header (file, policy, argv, trace mode), the
  live `[strace]` stream, the sample transcript, and the final `Sandbox result`
  line. Everything that would have gone to the terminal lands here, because the
  spawn detached all three streams.

### `corebytes --ps` reads detached runs back

Only background workers write `meta.json` (a foreground run already reached the
terminal), so `cli/ps.py` lists exactly the detached instances. It walks every
folder under `APPS_DIR`, parses each `meta.json`, and renders one Rich table. The
key reconciliation (shared with the GUI Processes tab via `background.py`
helpers): a stored `starting`/`running` whose recorded PID is no longer alive is
shown as **`lost`** rather than trusting the file forever — and a PID is only
ever *signalled* (by `--kill`) after `is_corebytes_worker` confirms its identity
via `/proc`, so a planted `meta.json` can never make CoreBytes kill an unrelated
process.

```mermaid
sequenceDiagram
  participant U as "human"
  participant CLI as "pipeline.py (--background)"
  participant SP as "stages._spawn_background"
  participant W as "worker (background.py)"
  participant SB as "LinuxSandbox"
  participant M as "meta.json / background.log"
  participant PS as "corebytes --ps"

  U->>CLI: "corebytes --background <file>"
  CLI->>CLI: "blocked cache entry? → refuse"
  CLI->>CLI: "skip analysis stages (user already decided)"
  CLI->>SP: "sandbox_stage(background=True)"
  SP->>W: "Popen(..., start_new_session, WORKER_ENV=1)"
  Note over SP,W: "detached: own session, stdin/out/err redirected"
  W->>M: "write status=starting (pid, policy=unknown)"
  W->>W: "re-check blocked bytes → status=refused if blocked"
  W->>SB: "resolve_policy(); status=running"
  SB-->>W: "live [strace] stream"
  W->>M: "append trace + transcript to background.log"
  SB-->>W: "SandboxResult (stopped / timedout / exit code)"
  W->>M: "write terminal status + reason + duration"
  U->>PS: "corebytes --ps"
  PS->>M: "read every APPS_DIR/*/meta.json"
  PS->>PS: "reconcile running+dead PID → 'lost'"
  PS-->>U: "table: app, status, pid, reason, policy, duration"
```

---

## 3. The strict boundary (so no reader thinks the daemon auto-runs files)

The two pieces sit on opposite sides of the human gate. The daemon produces only
a **hint**; a detonation is a **separate, human-initiated** act.

```mermaid
flowchart LR
  subgraph DAEMON["daemon — background, unprivileged"]
    direction TB
    D1["watch folder"] --> D2["static-only triage<br/>(YARA / entropy / IoC, no network)"]
    D2 --> D3["desktop notification<br/>= a HINT, never a verdict"]
  end
  subgraph HUMAN["the human gate"]
    G["user reads the hint and<br/>decides to analyse / detonate"]
  end
  subgraph DETONATE["detonation — human-initiated"]
    direction TB
    T1["corebytes <file> (GUI/CLI)<br/>or corebytes --background <file>"] --> T2["policy gate + output monitor"]
    T2 --> T3["sandboxed run<br/>(blocked bytes refuse)"]
  end
  D3 -.->|"no automatic path"| G
  G ==>|"explicit command"| T1
```

The dashed edge is the whole point: **nothing** connects the daemon's hint to a
run. The daemon never calls the sandbox, never writes the cache, never acts as
root. The background worker, on the far side, only ever starts from the user's
own `--background` command and still refuses once-flagged bytes. Keep that gap
intact — a convenience that lets a triage result auto-launch a file would break
invariants 1, 2 and 5 at once.

---

## 4. Shared state under `~/.corebytes/`

| Path | Writer | Role |
|---|---|---|
| `daemon/seen.json` | daemon (`SeenStore`) | SHA-256 of every file already triaged, so a restart does not re-notify; separate from the analysis cache by design |
| `apps/<sample>/meta.json` | background worker | per-instance lifecycle registry that `--ps` and the GUI read |
| `apps/<sample>/background.log` | background worker | live detached run evidence (trace + transcript) |
| `apps/<sample>/spawn.stderr` | `_spawn_background` | stdout/stderr of the detached worker, for spawn-time failures |
| `analysis-cache.json` | pipeline only | SHA-256 → facts + `blocked`; the daemon and worker **read** it (cache-hit / block check) but never write it |

Both detached pieces read the shared cache and neither writes it: the daemon so
it never forges a partial entry, the worker so a detached run carries no verdict
until its findings are read back.
