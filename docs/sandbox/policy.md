# Sandbox: policy

The policy is the declarative half of a detonation: what the file may
see, reach and consume (`sandbox/linux/policy.py`). The sandbox runner
(`docs/sandbox/sandbox.md`) translates it into commands and fences, the
backends module (`docs/sandbox/backends.md`) builds the command.

## The `Policy` dataclass

| Field | Meaning |
|---|---|
| `name` | policy name; also names the persistent home folder when `home_mode = "persistent"` |
| `intent` | program class — `"detonate"`, `"app"` or `"browser"` (`INTENTS`) |
| `network` | `"none"` blocks all network, `"host"` shares the host network |
| `fs_read` | host paths the program may read (read-only inside) |
| `fs_write` | host paths the program may change (writable inside) |
| `home_mode` | `"tmpfs"` = ephemeral home thrown away after the run, `"persistent"` = real user home for app/browser (config in `~/.config` resolves like on the host), private per-policy home for detonate |
| `gui` | expose the X11/Wayland sockets and the GPU device |
| `audio` | expose the PipeWire/PulseAudio socket |
| `dbus` | expose a filtered session bus instead of the raw host one |
| `dbus_talk` | D-Bus names the program may talk to (checked by the proxy) |
| `seccomp` | syscall filter mode — `"denylist"`, `"allowlist"` or `"off"` |
| `trace` | run under the strace watcher so every syscall becomes monitor evidence (see below) |
| `no_new_userns` | block nested user namespaces (a common escape step) |
| `memory_mb` | cgroup memory cap, 0 = unlimited |
| `pids_max` | process cap, 0 = unlimited |
| `cpu_percent` | CPU quota, 0 = unlimited |
| `timeout` | wall-clock cap in seconds, 0 = no cap |

Defaults come from the intent (see `default_policy`): **detonate** = the
tightest sheet, tmpfs home, no network, hard caps and `trace = true` — an
untrusted sample is watched; **app** = persistent home, softer caps,
trace off; **browser** = network + GUI + audio + filtered D-Bus and
nested-userns enabled for the browser's own sandbox.

## Profile shape

Plain TOML (one flat table, matching `load_policy`; comments survive the
round trip):

```toml
# CoreBytes sandbox policy
# Edit with:  corebytes --policy <file>
name = "sample-service_sync"
intent = "detonate"
network = "none"
fs_read = [ "/home/andreas/samples" ]
fs_write = [  ]
home_mode = "tmpfs"
gui = false
audio = false
dbus = false
seccomp = "denylist"
trace = true
no_new_userns = true
memory_mb = 1024
pids_max = 128
cpu_percent = 200
timeout = 30
```

## `trace` — watching instead of trusting

When `trace` is set, the sample is *not executed directly*: the backends
module wraps it as `sh -c 'strace -f -q -s 128 -o /dev/stderr "$@"'`, so
every syscall the confined program makes travels to the monitoring
system as text in the same evidence stream. The syscall signal table
(`LINUX_SANDBOX_SYSCALLS`) and the honeypot detector read it — crime is
caught while it happens, even for a sample that prints nothing.

The tracer needs internal reach: seccomp unblocks exactly
`SANDBOX_TRACE_SYSCALLS` (`ptrace`, `process_vm_*`), scoped to the jail's
own pid namespace, filter stays unstrippable. Honeypot decoys
(`SANDBOX_HONEYPOT_FILES`) are mounted read-only into the ephemeral home
so file hunting leaves static evidence.

On by default for detonate, off for app/browser (an strace-metered
Firefox is pure noise, not more safety).

## Resolve, describe, override

`resolve_policy(file)` → saved TOML in `SANDBOX_CONFIG_FOLDER` wins,
else the intent default; the engine's `--show-policy` panel and the
policy editor (`--policy`) read exactly the resolved sheet
(`describe()` returns the human view). Integrity is maintained by
round-trip rules: whatever the editor saves, `load_policy` parses back.
