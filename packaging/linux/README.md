# CoreBytes privileged helper — Linux packaging

These files install the CoreBytes privileged sandbox helper
(`corebytes-helper`, from `rust/corebytes_helper`) as a local **root** service.
They are **opt-in**: the normal CoreBytes install does not add a root service.
Install them with [`installers/install_corebytes_helper.sh`](../../installers/install_corebytes_helper.sh).

## What the helper is

A fixed menu of typed operations (CLAUDE.md invariant 11), run as root, that the
unprivileged CoreBytes app (GUI / daemon / CLI) calls to apply **cgroup v2**
resource limits to sandbox instances. It never runs a command line, never takes
a policy from a sample, and never decides anything — it carries out one of
`start_sandbox`, `stop_sandbox`, `set_limits`, `status`, `version`, `ping`,
validates every argument, and fails closed.

## Trust model

- **The gate is `SO_PEERCRED`, not file permissions.** The helper reads the
  connecting process's uid from the kernel and serves only the uids in the
  allowlist (`COREBYTES_ALLOW_UID` in `/etc/corebytes/helper.conf`). Everything
  else is refused before the request is parsed.
- **The socket** lives at `/run/corebytes/helper.sock`, mode `0660`, group
  `corebytes`. Running the service as `Group=corebytes` makes the socket
  reachable by desktop users in that group; the credential allowlist still
  decides who is actually served. File permissions are defense in depth.
- **Binary integrity.** On start the helper refuses to run as root from a
  binary (or directory) that is not root-owned or is group/world-writable, so a
  non-root user cannot swap in code that then runs as root.

### Why no polkit here

An earlier sketch paired `SO_PEERCRED` with polkit. This build uses a static
uid allowlist instead: it needs no D-Bus round trip, no interactive agent, and
no policy file that could drift from the code. Polkit (an interactive "authorize
this sandbox action" prompt) remains a possible future option for a multi-user
desktop; it is not needed for the single-user model and is deliberately left
out rather than shipped unwired.

## Files

| File | Installed to | Purpose |
|---|---|---|
| `corebytes-helper.service` | `/etc/systemd/system/` | the root service |
| `helper.conf.example` | `/etc/corebytes/helper.conf` | the uid allowlist |

The service expects the binary at `/usr/lib/corebytes/corebytes-helper`.

## Validate on the target (required before merge)

Per CLAUDE.md §7 the helper is validated in the lab before any merge. systemd's
sandboxing directives interact with cgroup access in version-specific ways, so
on the actual target confirm:

1. `systemctl start corebytes-helper` comes up clean (`systemctl status`).
2. The allowlisted user can round-trip `version` and a real
   `start_sandbox` / `status` / `stop_sandbox`, and a **non**-allowlisted uid is
   refused.
3. The helper can actually create and write cgroups under
   `/sys/fs/cgroup/corebytes.slice` with the hardening in place (tighten or
   relax the unit's `Protect*` lines only with that confirmation).
