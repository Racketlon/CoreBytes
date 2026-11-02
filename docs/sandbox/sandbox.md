# Sandbox: handler and runtime monitor

`sandbox/handler.py` is the dispatcher, `sandbox/linux/sandbox.py` the one
backend that exists with real substance.

## `SandboxHandler` — the platform dispatch

The engine does not name an OS and passes no folder: `Engine.sandbox`
asks `DetectOS` for the *file's* OS and hands it to
`SandboxHandler(os)`, which resolves **two** things from exactly that
value:

1. the monitor handler (`handler_for_platform(os.lower())` — dynamic
   discovery, see `docs/monitoring/monitoring.md`);
2. the platform sandbox runner — one explicit `if os == "Linux":`
   branch in the handler building `LinuxSandbox`. Adding a platform is
   its folder plus two lines here; no registry machinery in between.

The config folder is **not** part of the dispatch: policies live in the
one shared `SANDBOX_CONFIG_FOLDER` (`~/.corebytes/sandbox`) no matter
which OS they were written for — every platform branch constructs its
runner with the same folder.

No platform branch for the OS → `run_sandbox` answers `-2` with an
honest message ("Sandbox for Windows/MacOS/... is not yet supported").
There is deliberately **no shared base class**: with one platform, an
observable ABC would only spec something that does not exist yet —
`LinuxSandbox` is the reference, a platform folder copies its shape,
and if a second platform ever appears, *then* the shared seam gets
extracted from real use. The handler stays the one file that names the
platforms.

## Watching instead of trusting (`trace`)

The detonate default runs the sample *not* directly but under the strace
wrapper: `sh -c 'strace -f -q -s 2048 -o /proc/self/fd/0 "$@"'`. Every syscall
becomes one text line in the same evidence stream the sandbox loop
tails — so the monitoring package scans what the sample *does*, not
only what it prints. See `docs/monitoring/monitoring.md` (two evidence
streams) and `docs/sandbox/policy.md` (the flag and the tracer
trade-off); the honeypot decoy mounts live in the filesystem view.

| Input | Behaviour |
|---|---|
| macOS / Windows / unknown / no branch | honest "not yet supported", result code `-2` |
| Linux | `LinuxSandbox.run(path, argv, policy)` |

Everything where Windows would need substance is honest about its absence
instead of pretending a layer exists: the Windows config lives in
`configs.py` (`SANDBOX_WINDOWS_*`) but is parsed only as far as the engine
remains able not to *execute* anything before deleting it.

## `LinuxSandbox.run(path, argv, policy) -> SandboxResult`

Start-to-stop in one call, layers strictly ordered:

```
profile setup     (runtime root as new home, /etc read-only)
systemd-run scope (cgroup limits: MemoryMax / CPUQuota / TasksMax)
bwrap layer       (filesystem view + seccomp filter)
└─ exec <path> <argv>   ← (the only line that runs user bytes)
monitor           (timer thread in parallel, reads the same output pipe)
stop              (bounded SIGTERM then SIGKILL to the whole process group)
returns SandboxResult(exit_code, timed_out, stopped, duration, backend,
                      limits, seccomp, output)
```

`SandboxTimeout` gives the run its stop authority: whichever of (time limit,
command finished, monitor finds evidence) comes first — the monitor *wins*
by killing earlier at evidence; "run to the time limit" is the fallback,
never the strategy.

## `SandboxResult`

| Field | Meaning |
|---|---|
| `exit_code` | child's real exit code, `-15` when the monitor/timeout SIGTERM'ed it, `-2` unusable OS |
| `timed_out` / `stopped` | the two "we ended it" flags (timeout vs monitor/kill) |
| `duration` | seconds (float) |
| `backend` / `limits` / `seccomp` | which layers were actually applied (for the policy panel) |
| `output` | the full captured stream — what `sandbox_evidence` and the AI consume |

## The runtime monitor — `corebytes/monitoring/`

Detection is a package of its own so it can grow without touching the
sandbox loop and later drive a Windows runner unchanged:

```
monitoring/
├── base.py      Monitor (ABC) + MonitorFinding — the detector contract
├── signals.py   SignalMonitor — the generic table detector (Linux table: LINUX_SANDBOX_SYSCALLS, trace stream only)
└── handler.py   MonitorHandler — ordered detector aggregation + scan()
```

The contract is deliberately narrow: `Monitor.scan(tail) -> finding|None`
on plain decoded text. No process handle, no kill path, no platform
dependency — a monitor never kills anything (see
`docs/monitoring/monitoring.md` for how to add one, and why).

Design property: **detect/kill separation** — `LinuxSandbox` holds one
`MonitorHandler` (`self.monitor`), and its select-loop (`sandbox.py`,
`_spawn`) is the *only* place that turns a finding into
`_kill_process_group` (SIGTERM → SIGKILL, whole process group). If the
sample wedges or the buffer grows, the stop authority never depends on the
sample's cooperation: the loop and the kill were there before detectors
were, and swap independently of them.
