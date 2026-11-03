# Sandbox: backends (`sandbox/linux/bwrap.py`)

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

## What bwrap does *not* cover

- **not the seccomp-by-itself** (see `docs/sandbox/seccomp.md`) — the denylist
  is compiled separately and handed over as fd;
- **not the kill authority** — that stays with the monitor outside the
  namespace (`docs/sandbox/sandbox.md`).

Everything under bwrap can die the moment the wrapper's process group gets
stopped — which is exactly how the monitor stops the detonation.
