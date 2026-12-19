# The eBPF tracer (Linux kernel evidence stream)

The eBPF tracer is CoreBytes' Linux kernel tracer (the tracers are roadmap item 5
in CLAUDE.md §9; the source comments number it with the Phase-4 work it was built
alongside): a set of [aya](https://aya-rs.dev) programs that watch a sandboxed
box's process tree from
inside the kernel and emit one trusted *marker line* per event for the Python
monitoring layer to scan. It is being built to replace `strace` as the trusted
evidence stream — where strace wraps a process, the kernel probes see every
`execve`, `connect`, `unshare` and `setns` a sample makes regardless of how it
was spawned, and read them from the kernel, where a sample cannot forge or hide
them the way it can rewrite its own stdout. Like every Rust component it returns
**facts only**: it computes no verdict and sets no trusted marker on its own
initiative — Python decides (CLAUDE.md invariant 9).

- Rust: `rust/corebytes_ebpf/` (a self-contained nightly workspace).
- Python: `src/corebytes/monitoring/ebpf_monitor.py`, over the
  [`Monitor`/`SignalMonitor` contract](monitoring.md)
  (`monitoring/base.py`, `monitoring/signals.py`).
- Signal table: `config/configs.py` `LINUX_SANDBOX_EBPF`.

> **Two invariants frame everything below.** (1) The evidence is a *trusted*
> marker from the kernel through our tracer, never the sample's own output: the
> tracer writes `CB_EXEC` / `CB_CONNECT` / `CB_NS` lines, and the Python reader
> consumes only the tracer's own pipe (CLAUDE.md invariant 3). (2) It **fails
> closed**: a tracer that cannot load, or that cannot be scoped to the box's
> cgroup, means "no evidence", never "clean" (invariant 8) — the Python side
> refuses to run the tracer unscoped rather than trace the whole host.

---

## 1. Why a kernel tracer

strace sees only what it wraps and costs a `ptrace` stop per syscall; a sample
that re-execs, double-forks or drops a child outside the wrapped tree can slip
its narration. A cgroup-scoped eBPF probe sees the *whole* box subtree at the
kernel boundary and narrates the handful of syscalls that matter for a sandbox
escape or a C2 beacon — the single events a shell, a reverse-shell tool, a
privilege-escalation attempt or a namespace-escape cannot avoid. Because the
kernel fills the event record, the sample cannot forge it (invariant 3), and
because the probe is scoped to the box's cgroup it never watches the host.

Current status (honest): the probes are **host-validated** — the execve probe is
lab-validated on the host (see the `corebytes-ebpf-tracer` memory note), and the
connect/unshare/setns probes and the Python `EbpfIntrusionMonitor` are wired and
tested. It is an **integration target**, not yet the default evidence stream for
a detonation: the AsyncFd ring-buffer reader rides a deprecated-but-only-
available aya constructor, the privileged launch is still an injected argv (not
yet a helper menu op), and it is excluded from the stable Rust workspace and CI.
Treat it as the forward-looking Linux tracer, not a shipped replacement for
strace/Sysmon.

---

## 2. Crate layout

```mermaid
flowchart TD
  subgraph NW["rust/corebytes_ebpf/ — self-contained NIGHTLY workspace (excluded from rust/Cargo.toml)"]
    direction TB
    COMMON["corebytes-ebpf-common<br/>#![no_std] — shared #[repr(C)] event structs<br/>ExecEvent · ConnectEvent · NsEvent"]
    KERN["corebytes-ebpf-ebpf<br/>#![no_std] #![no_main] — the BPF programs<br/>target bpfel-unknown-none"]
    USER["corebytes-ebpf (corebytes-tracer)<br/>userspace loader + ring-buffer reader (tokio)"]
    BUILD["build.rs<br/>aya-build: compile the kernel crate with<br/>bpf-linker, embed the ELF in OUT_DIR"]
    KERN -->|"include_bytes_aligned!"| USER
    COMMON --- KERN
    COMMON -->|"user feature: impl aya::Pod"| USER
    BUILD --> USER
  end
  note["nightly + rust-src + bpf-linker.<br/>Kept out of the stable workspace so the<br/>engine/schema/helper never pull the BPF toolchain."]
  NW -.-> note
```

- **`corebytes-ebpf-common`** — `#![no_std]` plain-old-data event structs that
  cross the ring buffer verbatim (`#[repr(C)]`). Shared by both sides; the
  `user` feature adds `unsafe impl aya::Pod` so only the userspace crate links
  aya. The kernel crate never enables it, staying `no_std`.
- **`corebytes-ebpf-ebpf`** — the in-kernel programs (`#![no_std] #![no_main]`),
  built for `bpfel-unknown-none`. They emit facts into ring buffers and decide
  nothing; a minimal panic handler exists only because a BPF program cannot
  unwind (the verifier rejects anything that could reach it).
- **`corebytes-ebpf`** (binary `corebytes-tracer`) — the userspace loader: it
  loads the embedded BPF ELF, attaches the tracepoints, scopes them to the box's
  cgroup, and prints one marker line per event.
- **`build.rs`** — `aya-build` compiles the kernel crate to the BPF target on
  **nightly** with bpf-linker and drops the ELF in `OUT_DIR`; `main.rs` pulls it
  in with `include_bytes_aligned!`. The whole subtree is pinned to nightly by its
  own `rust-toolchain.toml` and **excluded** from `rust/Cargo.toml`'s stable
  workspace (`default-members` builds only the loader + common on a host target),
  so the stable engine/schema/helper never pull in nightly or the BPF target.

---

## 3. The probes and the event path

Four tracepoint probes, each scoped to the sandboxed cgroup subtree. The
userspace loader writes the box's cgroup id into the single-slot `TARGET_CGROUP`
map; the kernel side drops any event whose `bpf_get_current_cgroup_id()` does not
match (an unset / `0` target means "unfiltered" — dev/testing only, never a real
detonation, where the privileged helper always passes the box's cgroup).

| Tracepoint | Marker | Struct | Watches for |
|---|---|---|---|
| `sys_enter_execve` | `CB_EXEC` | `ExecEvent` | a process in the box ran a program (the event a shell / priv-esc tool cannot avoid) |
| `sys_enter_connect` | `CB_CONNECT` | `ConnectEvent` | an *outbound* IPv4/IPv6 connection (C2 beacon, reverse shell, exfil, pivot) |
| `sys_enter_unshare` | `CB_NS` | `NsEvent` | a process creating new namespaces (the entrypoint for a userns priv-esc) |
| `sys_enter_setns` | `CB_NS` | `NsEvent` | a process joining an existing namespace (the shape of an `nsenter` escape) |

The kernel program reads each syscall's arguments at fixed offsets in the
tracepoint record, bounds every read, and on any read failure leaves the field
zeroed rather than submit stale or uninitialised bytes (fail closed). Non-IP
address families are dropped in-kernel so a UNIX or netlink socket never reserves
a ring slot. Each probe has its own ring buffer (`EVENTS`, `CONNECT_EVENTS`,
`NS_EVENTS`); if a buffer is full the event is dropped rather than block the
traced task.

```mermaid
flowchart LR
  subgraph K["kernel (corebytes-ebpf-ebpf)"]
    SC["sample syscall<br/>execve / connect / unshare / setns"]
    CG{"cgroup == TARGET_CGROUP?"}
    RB["reserve + fill #[repr(C)] event<br/>→ ring buffer"]
    SC --> CG
    CG -->|"no (not the box)"| DROP["drop"]
    CG -->|yes| RB
  end
  subgraph U["userspace (corebytes-tracer)"]
    RD["tokio AsyncFd reader<br/>select across 3 ring buffers"]
    EM["emit marker line<br/>CB_EXEC / CB_CONNECT / CB_NS<br/>(flushed per line)"]
    RD --> EM
  end
  subgraph P["Python (ebpf_monitor.py)"]
    CONS["EbpfIntrusionMonitor.consume()"]
    SIG["SignalMonitor(LINUX_SANDBOX_EBPF)<br/>regex rows, ^CB_ anchored"]
    LOG["append-only evidence log<br/>EVENT / ALERT / SUMMARY"]
    CONS --> SIG
    CONS --> LOG
  end
  RB --> RD
  EM -->|"stdout pipe (the only input)"| CONS
  SIG --> FIND["MonitorFinding (reason, matched)"]
  FIND --> ACT["alert · optional contain<br/>(kill the box cgroup)"]
  FIND --> VERDICT["for a detonation: trusted runtime evidence<br/>Python owns the verdict (invariant 9)"]
```

### How Python consumes it (`ebpf_monitor.py`)

`EbpfIntrusionMonitor.run()` launches the tracer from an injected `tracer_argv`
with `COREBYTES_TARGET_CGROUP` set to the box's cgroup id
(`cgroup_id_for_path` = the cgroup directory's inode), then feeds its stdout line
by line to `consume()`. `consume()` is the host-testable core: it accepts only
lines starting with `CB_EXEC ` / `CB_CONNECT ` / `CB_NS ` (a sample-controlled
process name or path therefore cannot smuggle in a fake event — defense in depth
on top of reading only the tracer's pipe), logs each as an `EVENT`, and scans it
with a `SignalMonitor` built from `LINUX_SANDBOX_EBPF`. That table is the same
`(regex, reason)` machinery strace and Sysmon use, resolved by the
`<OS>_SANDBOX_EBPF` naming convention (`signals.ebpf_signals_for_platform`); its
rows are `^CB_` anchored and carry high-precision intrusion signatures (a
web/service process spawning a shell, a reverse-shell tool, a priv-esc recon run,
a sudo/su/pkexec attempt, a compiler, a downloader, a binary executed from a
writable temp path, an outbound connection to a non-loopback host). A match
becomes a `MonitorFinding` (plain-language `reason`), appended to the evidence
log as an `ALERT` and passed to an optional notifier.

**Authority is deliberately bounded** (invariants 3, 4, 5): this is an
alert/annotate monitor, not a verdict engine. It records evidence and may raise
an alert; it never sets a trusted static marker and never moves a verdict on its
own. For an app box there is no detonation verdict to move — the value is the
logged evidence and the alert; for a detonation the findings are trusted runtime
evidence the Python verdict layer (not the tracer) acts on. An **opt-in**
containment action (`kill_cgroup`, writing `1` to `cgroup.kill`) can be injected
to stop the box on the first finding; it only ever *strengthens* confinement, so
it never conflicts with the "no auto-yes" rule, acts on a trusted `CB_` marker,
and is best-effort (a containment failure is logged `CONTAIN-FAILED`, never
raised, so evidence keeps flowing).

The privileged launch is injected as the caller's `tracer_argv`, so it can move
behind a fixed-menu helper op (invariant 11) without changing this module — the
GUI never runs as root; the helper will.

---

## Related docs

- [`./monitoring.md`](./monitoring.md) — the `Monitor` / `SignalMonitor`
  contract and the one-judged-stream rule this tracer plugs into.
- [`../rust/rust-engine.md`](../rust/rust-engine.md) — the Rust ↔ Python
  facts-only boundary the tracer obeys (returns facts, Python decides).
