# Sandbox: handler and runtime monitor

`sandbox/handler.py` is the dispatcher. There are now **two** backends with real
substance: `sandbox/linux/sandbox.py` (bubblewrap + seccomp + cgroups, watched by
an strace stream) and `sandbox/windows/sandbox.py` (Sandboxie-Plus, watched by a
Sysmon stream). Each lives behind one explicit `if/elif` branch; adding a third
platform is a folder plus two lines, no discovery magic.

> The deep Windows internals — box setup, the scrubbed spawn environment, the
> minimal-environment launcher and the filesystem/disk model — live in their own
> page: [`docs/sandbox/windows.md`](windows.md).

## Dispatch — one OS value in, one backend out

```mermaid
flowchart TD
  F[sample file] --> D[DetectOS]
  D -->|os string| H["SandboxHandler(os)"]
  H --> M["handler_for_platform(os)<br/>runtime monitor"]
  H --> B{os == ?}
  B -->|Linux| L["LinuxSandbox<br/>bubblewrap + seccomp + cgroups<br/>strace evidence stream"]
  B -->|Windows| W["WindowsSandbox<br/>Sandboxie-Plus<br/>Sysmon evidence stream"]
  B -->|other / none| X["return -2<br/>honest 'not yet supported'"]
  L --> R[(SandboxResult)]
  W --> R
  X --> R
```

The engine does not name an OS and passes no folder: `Engine.sandbox` asks
`DetectOS` for the *file's* OS and hands it to `SandboxHandler(os)`, which
resolves **two** things from exactly that value:

1. the monitor handler (`handler_for_platform(os.lower())` — see
   [`docs/monitoring/monitoring.md`](../monitoring/monitoring.md));
2. the platform sandbox runner — `if os == "Linux": LinuxSandbox(...)` /
   `elif os == "Windows": WindowsSandbox(...)`.

The config folder is **not** part of the dispatch: policies live in the one
shared `SANDBOX_CONFIG_FOLDER` (`~/.corebytes/sandbox`) no matter which OS they
were written for. `policy_for_host()` picks the policy *module* (Windows
Sandboxie policy under `os.name == "nt"`, Linux bwrap/strace policy otherwise) so
each interface reads the policy that is true about what its box actually
enforces.

No platform branch for the OS → `run_sandbox` answers `-2` with an honest message
("Sandbox for MacOS/... is not yet supported"). There is deliberately **no shared
base class**: `LinuxSandbox` and `WindowsSandbox` converge on the same *shape*
(`run(path, argv, policy) -> SandboxResult`) and the same result type, but they
share no inheritance — the seam is the `SandboxResult` contract and the
`MonitorHandler`, not an ABC. The handler stays the one file that names the
platforms.

## The detonation lifecycle (shared shape, two implementations)

Both backends run the same ordered lifecycle; only the mechanism of each layer
differs. **Watch, don't trust**: the sample runs under a tracer whose output is
the evidence stream, so the monitor scans what the sample *does*, not what it
prints — a sample's own stdout is never evidence (invariant 3).

```mermaid
flowchart TD
  P[resolve policy] --> C["build confinement<br/>Linux: profile + cgroup + bwrap + seccomp<br/>Windows: Sandboxie box ini + reload"]
  C --> S["launch the sample under a tracer<br/>Linux: strace wrapper<br/>Windows: cb_box_launcher in the box"]
  S --> WL[watch loop]
  WL --> EV{evidence?}
  EV -->|trusted monitor marker| K[stop: SIGTERM→SIGKILL /<br/>box terminate]
  EV -->|time limit| K
  EV -->|sample finished| DONE[assemble result]
  K --> DONE
  DONE --> RES["SandboxResult(exit_code, timed_out,<br/>stopped, duration, backend, limits, output)"]
```

`SandboxTimeout` (Linux) / the box watch loop (Windows) gives the run its stop
authority: whichever of *(time limit, command finished, monitor finds evidence)*
comes first — the monitor *wins* by killing earlier at evidence. "Run to the time
limit" is the fallback, never the strategy.

## Linux backend — `LinuxSandbox.run(path, argv, policy) -> SandboxResult`

Start-to-stop in one call, layers strictly ordered:

```
profile setup     (runtime root as new home, /etc read-only)
spawn env         (bwrap_spawn_env: --clearenv + a curated --setenv allowlist,
                   so no operator secret or host identity reaches the box)
systemd-run scope (cgroup limits: MemoryMax / CPUQuota / TasksMax)
bwrap layer       (filesystem view + seccomp filter)
└─ strace wrapper → exec <path> <argv>   ← (the only line that runs user bytes)
monitor           (timer thread in parallel, reads the same output pipe)
stop              (bounded SIGTERM then SIGKILL to the whole process group)
returns SandboxResult(...)
```

The detonate default runs the sample *not* directly but under the strace wrapper:
`sh -c 'strace -f -q -s 2048 -o /proc/self/fd/0 "$@"'`. Every syscall becomes one
text line in the same evidence stream the sandbox loop tails. See
[`docs/sandbox/policy.md`](policy.md) for the flag and the tracer trade-off; the
honeypot decoy mounts live in the filesystem view
([`docs/sandbox/filesystem.md`](filesystem.md)).

## Windows backend — `WindowsSandbox.run(...) -> SandboxResult`

Sandboxie-Plus provides the box (filesystem/registry/kernel-object isolation);
Sysmon provides the evidence stream. The box ini is written host-side and
`/reload`-ed, the sample is launched through `cb_box_launcher` (a minimal-env
Rust launcher — see [`windows.md`](windows.md)), and a watch loop replaces
`/wait` with a `/listpids` emptiness oracle plus the Sysmon ancestry-filtered
trace. The full wiring — policy → box → launcher → watch → result, the
environment scrub, and the closed-path/`ReadFilePath` filesystem model — is in
[`docs/sandbox/windows.md`](windows.md).

## `SandboxResult`

| Field | Meaning |
|---|---|
| `exit_code` | child's real exit code, `-15` when the monitor/timeout SIGTERM'ed it (Linux), a kill marker on Windows, `-2` unusable OS |
| `timed_out` / `stopped` | the two "we ended it" flags (timeout vs monitor/kill) |
| `duration` | seconds (float) |
| `backend` / `limits` / `seccomp` | which layers were actually applied (for the policy panel) |
| `output` | the full captured stream — what `sandbox_evidence` and the AI consume. On Windows the real evidence is the Sysmon trace, not the sample's console |

## The runtime monitor — `corebytes/monitoring/`

Detection is a package of its own so it can grow without touching either sandbox
loop:

```
monitoring/
├── base.py      Monitor (ABC) + MonitorFinding — the detector contract
├── signals.py   SignalMonitor — the generic table detector
├── handler.py   MonitorHandler — ordered detector aggregation + scan()
├── linux/       Linux syscall tables (strace stream)
└── windows/     Windows signal tables (Sysmon stream)
```

The contract is deliberately narrow: `Monitor.scan(tail) -> finding|None` on
plain decoded text. No process handle, no kill path, no platform dependency — a
monitor never kills anything (see [`docs/monitoring/monitoring.md`](../monitoring/monitoring.md)
for how to add one, and why).

Design property: **detect/kill separation** — the sandbox holds one
`MonitorHandler` (`self.monitor`), and its watch loop is the *only* place that
turns a finding into a stop (Linux: SIGTERM → SIGKILL on the whole process group;
Windows: box `/terminate`). If the sample wedges or the buffer grows, the stop
authority never depends on the sample's cooperation: the loop and the kill were
there before detectors were, and swap independently of them.
