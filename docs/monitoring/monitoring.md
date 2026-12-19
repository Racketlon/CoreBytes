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
| `windows/__init__.py` | `detectors()` | the Sysmon signal monitor (`WINDOWS_SANDBOX_SYSCALLS` rows — DNS/connect/file/registry) → honeypot monitor, same priority order as Linux; both judge the normalized **Sysmon** stream (`sandbox/windows/sysmon.py`), the trusted evidence channel on Windows |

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

## Monitor plugins (`~/.corebytes/monitors/<Name>/`, Phase 4)

A runtime monitor is a `Monitor` subclass (`monitoring/base.py`): it takes a
text tail and returns a finding or `None`, holding no process handle and no kill
authority. That is exactly what lets a new detector — a Snort traffic reader, an
ETW tail — join without touching the sandbox. Users extend detection by writing
their own such class and dropping it into `~/.corebytes/monitors/<Name>/`;
`monitoring/plugins.py` auto-loads it at analysis start and the registry runs it
alongside the built-in Signal and Honeypot monitors.

A plugin is one folder per monitor, containing a Python module (`__init__.py`,
`monitor.py`, or a single `.py` file) that defines a `Monitor` subclass with a
zero-argument constructor:

```python
# ~/.corebytes/monitors/SnortMonitor/monitor.py
from corebytes.monitoring.base import Monitor, MonitorFinding


class SnortMonitor(Monitor):
    # Optional: restrict to platforms; absent means every platform.
    platforms = ("linux",)

    def scan(self, tail: str) -> MonitorFinding | None:
        # Inspect the trusted trace/alert stream and report in plain language.
        if "ET MALWARE" in tail:
            return MonitorFinding(reason="Snort flagged malware traffic",
                                  matched="ET MALWARE")
        return None

    # Declaring stop() opts this monitor into STOP authority (see below).
    def stop(self) -> bool:
        return True
```

**Trust model.** A plugin is the user's *own* local code — the same trust level
as a policy or profile they wrote — and is imported and run in-process. It is
never loaded from an analysed file, a sample's bytes, or the network (official,
*shared* packs will be signed before they are trusted this way; CLAUDE.md §9).
It is loaded from a dedicated module id without touching `sys.path`, so it cannot
shadow a stdlib or CoreBytes module.

**Stop vs. annotate authority.** By default a plugin is *annotate-only*: its
finding is shown to the analyst as a non-evidence `[sandbox] note:` hint and
**never** stops the run or moves the verdict (invariant 5). A plugin that should
be allowed to *stop* a detonation must say so explicitly by defining a `stop()`
method on its class; only then do its findings join the kill path and count as
trusted runtime evidence, exactly like a built-in. The `[sandbox] note:` lines
are appended by the sandbox after the sample-controlled output is sanitized, so a
sample can neither forge one nor turn one into evidence.

**Selection — global and per-instance.** Each monitor (built-ins included, by
class name) can be turned on or off. The default is enabled, so a missing or
malformed settings file never silently hides a monitor; only an explicit choice
disables one, and a disabled monitor is always reported as disabled, never
dropped silently. Turning a monitor off reduces detection sensitivity, never what
the sandbox allows (invariant 1).

```bash
corebytes settings monitors                       # list built-ins + plugins + state
corebytes settings monitor-disable SnortMonitor   # off globally
corebytes settings monitor-enable  SnortMonitor --instance box-7   # on for one instance
```

Resolution is per-instance override → global choice → default (enabled). The GUI
Settings tab shows the same checkable list (invariant 6).

**Fail-closed loading.** A plugin folder that cannot import, defines no `Monitor`
subclass, or whose monitor cannot be constructed is skipped — the built-ins and
every other valid plugin still run (invariant 8). `corebytes settings monitors`
reports which folders failed and why; a plugin can never crash the analysis it is
meant to observe.

## Related docs

- [User monitor plugins](plugins.md) — the standalone deep dive on the plugin
  contract, discovery and the additive-only registration.
- [eBPF tracer](ebpf.md) — the Linux kernel evidence stream (aya) that is
  being built to replace `strace` as the trusted trace source.
- [Sandbox overview](../sandbox/sandbox.md) and [Windows box](../sandbox/windows.md)
  — the detonation stacks whose streams this package judges.
