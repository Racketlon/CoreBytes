# Sandbox: backends (`sandbox/linux/backends.py`)

One backend: **bubblewrap** — a setuid-root container binary that CoreBytes
only *drives*, compiled with the distribution's hardening. Unlike
`firejail` (whose prior sublayer this replaces), bwrap shares zero state
with a configurable profile directory: no profiles to inherit, no
whitelist-drift, no per-app config that could go stale.

## Why bwrap won against firejail

The deciding property: **bwrap only changes what the sandboxed process
can see and do — it requires no trust before the first exec**. A firejail
profile with `noblacklist` or a stale default can be worked around by the
sample before the seen-filesystem is assembled; bwrap's view is
constructed *per-run* in one argv that is fully inspectable (see
`docs/workflows/full-trip-service-sync.md`, which prints the actual 134
arguments of a real run).

## The argv

`build_bwrap_command(argv...)` in `sandbox/linux/backends.py` assembles:

1. new namespace trio first: `--unshare-all` (user, pid, net, ipc, uts);
2. filesystem: `--tmpfs /`, `--ro-bind` for the runtime roots, `/etc`
   read-only (except the `SANDBOX_ETC_ALLOW` entries), `--dev-bind` for
   `null`+`random`, `--proc /proc`. On every standard-home run the fake
   `passwd`/`group` from `APPS_DIR/fake-etc` are bound **last** (later
   mounts win), shadowing the real user database so the sample names
   itself `corebytes` and reads no host usernames.
3. cgroup: via the surrounding `systemd-run --scope`, *not* inside bwrap
   (cleaner separation: limits come from systemd, visibility from bwrap);
4. seccomp: `--seccomp @SECCOMP_FD@` with pre-built filter applied to the
   new fd, *before* `--` and the exec's argv tail.

The assembled list is what the engine logs when asked for a trace print:
"the sandbox IS its command line" (nothing hides behind a config file
with sane defaults).

```mermaid
flowchart TD
  P["build_bwrap_command(policy, binary, argv)"] --> NS["namespaces first:<br/>--unshare-all --unshare-user<br/>--die-with-parent --new-session<br/>--clearenv (empty environment)"]
  NS --> BASE["private kernel surfaces:<br/>--proc /proc  --dev /dev<br/>--tmpfs /dev/shm  --tmpfs /tmp"]
  BASE --> NET{"policy.network == host?"}
  NET -->|yes| SHARE["--share-net"]
  NET -->|no| NONET["(no net namespace shared)"]
  SHARE --> UNS
  NONET --> UNS{"policy.no_new_userns?"}
  UNS -->|yes| DIS["--disable-userns<br/>(block nested userns escape)"]
  UNS -->|no| CAP
  DIS --> CAP["--cap-drop ALL"]
  CAP --> RT["_bwrap_runtime_view:<br/>--ro-bind-try each SANDBOX_RUNTIME_ROOTS<br/>(/usr /lib /lib64 /bin /sbin)<br/>+ --ro-bind-try /etc/&lt;name&gt; × SANDBOX_ETC_ALLOW"]
  RT --> HOME["--tmpfs /home then<br/>--dir /home/corebytes (tmpfs) or<br/>--bind real home (persistent);<br/>honeypot decoys ro on a traced detonate"]
  HOME --> GRANTS["--ro-bind-try each policy.fs_read<br/>--bind-try each policy.fs_write"]
  GRANTS --> FAKE["fake passwd/group bound LAST<br/>(later mount wins → shadows real /etc)"]
  FAKE --> SESS["optional: --dev-bind /dev/dri + X11/Wayland (gui),<br/>audio sockets, --ro-bind dbus proxy socket"]
  SESS --> SEC{"seccomp_path set?"}
  SEC -->|yes| SECFD["--seccomp @SECCOMP_FD@<br/>(engine substitutes the open fd)"]
  SEC -->|no| ENV
  SECFD --> ENV["--setenv K V for each env var"]
  ENV --> TRC{"policy.trace?"}
  TRC -->|yes| SHIM["wrap in sh -c strace -f -q -s 128<br/>-o /proc/self/fd/0 … exec the sample 0&lt;/dev/null<br/>then -- binary argv"]
  TRC -->|no| DIRECT["-- binary argv"]
```

The order is load-bearing: namespaces and `--cap-drop ALL` come before
any bind, the fake `/etc/passwd`/`group` are bound *after* the real `/etc`
so the later mount shadows them, and `--seccomp` is wired before the `--`
so the filter is in force at the first instruction (see
`docs/sandbox/seccomp.md`).

## What bwrap does *not* cover

- **not the seccomp-by-itself** (see `docs/sandbox/seccomp.md`) — the denylist
  is compiled separately and handed over as fd;
- **not the kill authority** — that stays with the monitor outside the
  namespace (`docs/sandbox/sandbox.md`).

Everything under bwrap can die the moment the wrapper's process group gets
stopped — which is exactly how the monitor stops the detonation.
