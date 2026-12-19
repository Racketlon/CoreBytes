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

## Profiles and per-app policies

Both live as flat TOML files in `SANDBOX_CONFIG_FOLDER` (`~/.corebytes/sandbox`),
but they serve different purposes and are kept apart by a marker:

- A **profile** is a reusable template (`detonate`/`app`/`browser` are the
  read-only built-ins; custom ones are created with `--profile NAME` or the
  GUI's Profiles tab). Its file has no companion marker.
- A **policy** is a companion for one app or file name. It is created with
  `--policy <file>`, "Save app policy …" on Home, or the GUI Policies tab,
  and gets a `<stem>.trusted` marker so `resolve_policy()` honours its values
  instead of falling back to the hard defaults. Editing a profile must not
  write that marker, or it would appear as a policy and be applied to an
  unrelated program.

The file stem is the **app key** used for resolution (`firefox-esr.toml` for
the `firefox` launcher, which is followed to `/usr/bin/firefox-esr`). The TOML
`name` field is only a friendly label (`Firefox`) shown in the CLI/GUI lists;
renaming the label does not detach the policy from its app.

`--profiles` / `--policies` list the two groups, `--delete-profile` /
`--delete-policy` remove them. The GUI has matching **Profiles** and
**Policies** tabs with the same editing layout.

## Profile shape

Plain TOML (one flat table, matching `load_policy`; comments survive the
round trip):

```toml
# CoreBytes sandbox policy
# Edit with:  corebytes --policy <file>
name = "sample-service_sync"
intent = "detonate"
network = "none"
fs_read = [ "/home/corebytes" ]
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

The resolution path is where **invariant 8 (fail closed)** lives: a
companion TOML only takes effect when a `.trusted` marker proves a human
approved *these exact bytes* (the marker stores the file's SHA256). A
companion with no matching marker — the way a sample would try to smuggle
in a softer sheet by sharing a name — is clamped field-by-field back to
the hard detonate sheet, not rejected. Either way the sample's own folder
is re-granted read-only last, because something has to be executable.

```mermaid
flowchart TD
  F["resolve_policy(file_path)"] --> C{"companion_policy_path:<br/>&lt;stem&gt;.toml exists?"}
  C -->|no| D["detonate_policy(file)<br/>hard default, no network,<br/>tmpfs home, trace on"]
  C -->|yes| L["load_policy(companion)<br/>reject unknown keys"]
  L --> T{"is_policy_trusted?<br/>&lt;stem&gt;.trusted marker<br/>binds this file's sha256"}
  T -->|"no marker / hash mismatch /<br/>legacy marker without hash"| CLAMP["CLAMP every field to detonate:<br/>intent=detonate, network=none,<br/>fs_read/fs_write=[], home=tmpfs,<br/>gui/audio/dbus off, seccomp=denylist,<br/>trace=on, caps = POLICY_DETONATE_*"]
  T -->|"marker matches bytes"| KEEP["keep the companion's granted sheet"]
  D --> G
  CLAMP --> G
  KEEP --> G{"intent == detonate?"}
  G -->|yes| SELF["append the sample file itself to fs_read<br/>(only the file, never its parent — finding #23)"]
  G -->|no| R["resolved Policy"]
  SELF --> R
```

The `Policy` dataclass the resolver returns — one flat permission sheet,
grouped by what each field governs:

```mermaid
flowchart LR
  subgraph identity["identity / class"]
    N["name"]
    I["intent: detonate / app / browser"]
  end
  subgraph reach["reach"]
    NET["network: none / host"]
    FR["fs_read[]"]
    FW["fs_write[]"]
    HM["home_mode: tmpfs / persistent"]
  end
  subgraph session["session plumbing"]
    GU["gui"]
    AU["audio"]
    DB["dbus"]
    DT["dbus_talk[]"]
  end
  subgraph kernel["kernel fences"]
    SC["seccomp: off / denylist / allowlist"]
    TR["trace (strace watcher)"]
    UN["no_new_userns"]
  end
  subgraph caps["resource caps"]
    ME["memory_mb"]
    PI["pids_max"]
    CP["cpu_percent"]
    TO["timeout"]
  end
```
