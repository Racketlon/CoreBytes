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

## `set_filter()`

`set_filter(ADMIN=False) -> int` — compiles one filter via pyseccomp and
returns the fd to be passed on:

| Action | Permitted |
|---|---|
| `SCMP_ACT_ALLOW` | everything not denylisted |
| `SCMP_ACT_ERRNO(EPERM)` | everything on the denylist — silently, no kill; the layer here is *reduce*, not *detect* |

The **allowlist**
(`SANDBOX_SECCOMP_ALLOWLIST`, kept in configs for future work) exists as a
compiled reference but is currently not the active mode: deny-by-list is
more forgiving for ordinary binaries while allow-by-list breaks normal
`glibc` startup paths more often than it catches malware.

## What the denylist is not

- **not the main defence** — the filesystem view, the cgroup caps and the
  monitor each carry their own stop authority. seccomp is a
  transparency-preserving hardening layer; a stealthy sample must first
  survive bwrap's namespaces, and the monitor needs no syscall *result*
  to stop it (its rows scan the strace lines of deliberate attempts).
- **not "silent EPERM as a detector"** — the sample sees a normal-looking
  `EPERM` on restricted syscalls and continues; detection-by-error-behaviour
  is not a goal of this layer.
