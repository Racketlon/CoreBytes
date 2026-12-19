# Sandbox: seccomp (`sandbox/linux/seccomp.py`)

The syscall filter of the bwrap layer — compiled once per run and handed to
bwrap as a pre-built fd.

## The denylist

`SANDBOX_SECCOMP_DENYLIST` in `configs.py`, +27 rides:

| Family | Syscalls (selection) |
|---|---|
| introspection | `ptrace`, `process_vm_readv`, `process_vm_writev`, `kexec_load` |
| mount / drivers | `mount`, `umount2`, `swapon`, `swapoff`, `init_module`, `finit_module`, `delete_module` |
| boot / time Apple-OS style | `reboot`, `settimeofday`, `clock_settime` |
| network admin | `setsockopt` on raw sockets is *not* blocked; what *is* blocked: `socket(AF_PACKET)`, `socket(AF_NETLINK)`, `bpf` |
| namespace escapes | `unshare`, `setns`, `clone` with `CLONE_NEWUSER`-shaped flags |
| signals of other processes | `kill` on non-child pids is *out of scope* here (the monitor kills by pid — from *outside* the filter), the *sample's* `kill` is limited by pid-namespace |

The
` bwrap --seccomp <fd> -- <exec>` wiring guarantees the filter is applied
*before* the sample's first instruction (never "filter after first exec",
which is how `firejail`-style wrappers historically leaked their first
syscalls).

## From mode to fd

`build_seccomp_program(mode, allow)` compiles the BPF once per run;
`write_seccomp_program` drops it in a private temp file whose fd the
backend substitutes for `@SECCOMP_FD@`. The `allow` tuple is how the
tracer's own syscalls (`SANDBOX_TRACE_SYSCALLS`) get through when
`policy.trace` is set, without opening them for anyone else.

```mermaid
flowchart TD
  M{"mode"} -->|off| NONE["return None<br/>(namespaces + caps only)"]
  M -->|denylist| DL["default = SCMP_ACT_ALLOW<br/>rule per SANDBOX_SECCOMP_DENYLIST name<br/>→ EPERM, SKIPPING any name in allow[]"]
  M -->|allowlist| AL["default = EPERM<br/>rule per SANDBOX_SECCOMP_ALLOWLIST<br/>+ allow[] → SCMP_ACT_ALLOW"]
  DL --> RES["seccomp_syscall_resolve_name(name)"]
  AL --> RES
  RES --> EX{"number &lt; 0?<br/>(not on this kernel)"}
  EX -->|yes| SKIP["skip — nothing to filter"]
  EX -->|no| ADD["seccomp_rule_add(ctx, action, number)"]
  ADD --> BPF["seccomp_export_bpf → raw BPF bytes"]
  SKIP --> BPF
  BPF --> FILE["write to private temp .bpf file"]
  FILE --> FD["bwrap --seccomp &lt;fd&gt; -- exec<br/>filter live before the first instruction"]
```

Denylist is the active mode (`default = allow`, deny the curated escape
and kernel primitives); allowlist is compiled but parked because
allow-by-list breaks ordinary glibc startup more than it blocks malware.

## The two actions

`build_seccomp_program` compiles directly against `libseccomp` (via `ctypes`,
not a Python binding), so there is no `set_filter` entry point — the backend
calls `write_seccomp_program` and substitutes the resulting fd for
`@SECCOMP_FD@`. Each compiled rule uses one of two actions:

| Action | Applied to |
|---|---|
| `SCMP_ACT_ALLOW` | everything not denylisted (denylist mode's default) |
| `SCMP_ACT_ERRNO(EPERM)` | each denylisted syscall — silently, no kill; this layer is *reduce*, not *detect* |

## What the denylist is not

- **not the main defence** — the filesystem view, the cgroup caps and the
  monitor each carry their own stop authority. seccomp is a
  transparency-preserving hardening layer; a stealthy sample must first
  survive bwrap's namespaces, and the monitor needs no syscall *result*
  to stop it (its rows scan the strace lines of deliberate attempts).
- **not "silent EPERM as a detector"** — the sample sees a normal-looking
  `EPERM` on restricted syscalls and continues; detection-by-error-behaviour
  is not a goal of this layer.
