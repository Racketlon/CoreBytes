# Monitoring: detectors, handler and how to add one

`corebytes/monitoring/` is the runtime-detector package. The sandbox
streams the sample's evidence through a `MonitorHandler`; each detector is
a `Monitor` that scans a text tail and either reports a `MonitorFinding` or
stays silent.

## One judged stream, one presented stream

| Stream | Source | Judged? | Table |
|---|---|---|---|
| sample output | the sample's own stdout/stderr | **no — presented to the user only** | — |
| syscall trace | the strace wrapper (`policy.trace`), one line per syscall into a hidden stream | **yes — the only judged evidence** | `<OS>_SANDBOX_SYSCALLS` + honeypot decoys |

Not judging the visible output is a correctness rule, not a limitation:
everything a sample prints is fully sample-controlled, so a printed line
can claim anything ("cannot connect", "ransom note", a crash text of an
honest program) and even print lines *shaped like* our trace evidence.
The earlier output signal table was removed for exactly that reason; a
printed claim is never a finding, and even a crafted `echo 'rename(...) = 0'`
frame dies only at the honest schedule timeout. The visible output still
appears in the terminal (nothing is hidden), and the sandbox appends its
kill reason as an explicit `[sandbox] signal: <reason>` marker there.

The trace stream is what closes the "silent sample" gap: malware can skip
printing, but every action still crosses the syscall boundary, and the
tracer (not the sample) narrates it. The cost is honest and confined:
strace needs the `ptrace` family inside the jail, so `trace` unblocks only
`configs.SANDBOX_TRACE_SYSCALLS` for the *tracer*; reaches stay inside the
jail's own pid namespace, and a traced process can never strip its own
seccomp filter. Honeypot decoys (read-only decoy files mounted into the
ephemeral home) ride the same stream: touching one is malicious by
static definition, not by heuristic.

**Anchoring rule for trace rows**: strace quotes byte buffers and argv
inside call lines, so `read(4, "rename(\"/x\", \"/y.CRYPT\")")` *looks*
like a ransom rename and `execve("/bin/sh", ["sh", "-c", "... crontab
..."])` *looks* like a persistence install although the sample only
printed or read those bytes. Every row is therefore anchored to the
start of a syscall line (`TRACE_LINE_HEAD` in `configs.py` handles the
strace pid prefixes, e.g. `5 rename(...)` or `[pid 1234] rename(...)`),
and `execve` rows match only the executed path — argv text never counts.
The honeypot monitor applies the same rule: its head
(`TRACE_FILE_SYSCALL_HEAD`) is built in `configs.py` from
`TRACE_FILE_SYSCALLS` — add a syscall name there and the decoy pattern
rebuilds itself; a decoy's basename counts only inside a file-syscall
statement, never inside quoted content.

## The contract

```
Monitor.scan(tail: str) -> MonitorFinding | None
```

- *input*: decoded text, up to ~8 KB recent output with context;
- *output*: a finding, `reason` in plain user language (the exact string the
  verdict layer shows) — never signal-table jargon;
- *no process handle, no kill path*: a monitor reports; the sandbox kills.

## The pieces

| File / folder | Content | Job |
|---|---|---|
| `base.py` | `Monitor`, `MonitorFinding` | the detector contract + finding dataclass |
| `signals.py` | `SignalMonitor`, `syscall_signals_for_platform` | the generic table detector + the `<OS>_SANDBOX_SYSCALLS` config resolver for contributed platforms; shared, never branches on the OS |
| `honeypot.py` | `HoneypotMonitor` | decoy-honeypot detector, patterns derived from `configs.SANDBOX_HONEYPOT_FILES`; matches only file-syscall statements, never quoted content |
| `handler.py` | `MonitorHandler` | ordered detector list, `scan()` returns the first finding |
| `registry.py` | `handler_for_platform`, `available_platforms` | *discovers* platform folders and assembles shared + OS detectors |
| `linux/__init__.py` | `detectors()` | syscall trace monitor → honeypot monitor (priority order; both judge the trace stream only — with `trace` off the chain degrades to the limits layer) |
| `windows/__init__.py` | `detectors()` | empty until the Windows capture integration; ETW/event-log rows in the ready `WINDOWS_SANDBOX_SYSCALLS` placeholder table land with the platform folder |

The assembly point for production is `handler_for_platform(platform)` —
`LinuxSandbox` builds `self.monitor` with it. The shared detector always
comes first, then the platform folder's detectors in declared order; the
handler returns the *first* finding, so order is priority.

## Adding a detector (shared or OS-specific)

1. subclass `Monitor` (contract: `scan(tail: str) -> MonitorFinding | None`
   on plain decoded text), put the file in the package — e.g. `snort.py`
   with a `SnortAlertMonitor` parsing snort alert output as a *source* of
   findings;
2. return a `MonitorFinding` with a user-language `reason` and the matching
   span in `matched` for debugging; a monitor never kills anything;
3. register it — shared detectors belong in `registry.shared_detectors()`,
   platform-only sources into the platform folder's `detectors()` list;
4. tests like `tests/sandbox/test_monitoring.py`: harmless-payload, hit and
   priority-ordering cases.

## Adding a platform (the open-source path)

Creating a folder is the entire integration — no shared code changes:

1. add the trace table to `configs.py`, named by convention:
   `MACOS_SANDBOX_SYSCALLS: list[tuple[str, str]]` — one (regex, reason)
   pair per behaviour over your platform's recorded event stream, reason
   in plain user language;
2. create `corebytes/monitoring/macos/` (or `android/`, `freebsd/`, ...)
   with an `__init__.py` exposing `detectors() -> list[Monitor]`, usually
   `[SignalMonitor(syscall_signals_for_platform("macos"))]` plus any
   OS-specific detector classes;
3. registry discovery (`pkgutil.iter_modules` over the package) finds it
   automatically: `available_platforms()` lists it, `handler_for_platform`
   merges it; names starting with `_` and `__pycache__` are ignored;
4. a folder without its configs table fails with a clear direction
   (`MACOS_SANDBOX_SYSCALLS not found in configs.py`) — proven by
   `test_platform_without_trace_table_fails_with_clear_direction`;
5. each platform function is fetched once per sandbox build
   (`lru_cache`); detector construction is stateless, so fresh instances
   per run are safe.

`tests/sandbox/test_monitoring.py::test_new_platform_folder_is_picked_up_automatically`
proves the contributor flow end to end by dropping a `macos/` folder at
test time and asserting it is discovered and assembled.

## Why the kill stays outside

The package is platform-neutral on purpose: a Windows runner later does not
have `os.killpg`; its equivalent (`taskkill /T` / job objects) lives in the
respective platform sandbox module. Keeping every kill decision in the
sandbox layer means the whole monitoring stack — signatures today, snort,
ETW tail readers later — inherits kill behaviour it never has to know about.

When the sandbox kills on a finding, the run loop appends the reason as
an explicit `[sandbox] signal: <reason>` marker into the visible output
stream, and `cli/verdict.py` builds the "sandbox stopped this file"
verdict by reading exactly those markers. No verdict-side mapping table
exists anymore — a fresh detector reason is user-visible verbatim — so
keep reasons in plain user language, never signal or regex jargon.

## Custom monitorings (`~/.corebytes/monitor/`, Phase 4)

Users can extend what the runtime signal monitor flags without touching the
code, by dropping declarative monitor files into `~/.corebytes/monitor/`. Each
file is **data, never code** (CLAUDE.md §9): a regex over the sample's recorded
event stream plus the plain-language reason to show — the same shape as a
built-in row in `configs.<OS>_SANDBOX_SYSCALLS`. `monitoring/monitor_config.py`
loads, validates and appends them; CoreBytes never imports or runs anything from
the folder.

A monitor file (`~/.corebytes/monitor/<name>.toml`):

```toml
name = "watch-evil-host"        # lowercase ascii / digits / - / _
platform = "linux"              # linux | windows
intents = ["detonate"]          # subset of always | detonate | app | browser
pattern = 'connect\(.+1\.2\.3\.4'   # regex over the recorded syscall/event line
reason = "connected to the known-bad host 1.2.3.4"
enabled = true                  # set false to keep the rule but switch it off
```

Guarantees that make this safe to expose:

- **Additive only.** Custom rows are *appended* to the built-in table, so they
  can make the monitor flag *more*, never suppress a built-in finding or make a
  malicious sample look clean. A disabled rule simply removes the user's own
  added signal.
- **The user's own config, not a sample.** The files are read at analysis start
  (like a policy or profile), and a row still only matches the *recorded* event
  stream — a trusted tracer marker — so it watches what the sample executed, not
  what it printed (invariant 3).
- **Validated, bounded, fail-closed.** Every field is checked and the regex must
  compile; an invalid or unparseable file is skipped and never breaks analysis
  (invariant 8). `corebytes settings monitors` lists the active monitorings and
  shows exactly which files are invalid and why.
- **Never a confinement knob.** A custom monitor adds an *observation*; it cannot
  change the sandbox policy, the seccomp set, or any limit — those are not
  expressible here (invariant 1).

List them with `corebytes settings monitors`; the GUI Settings tab shows the
same (invariant 6).
