# Sandbox: filesystem view (`sandbox/linux/filesystem.py`)

The layer that answers "what does the detonated sample see?".

## The view

| Path | Access | Why |
|---|---|---|
| `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin` | read-only (`SANDBOX_RUNTIME_ROOTS`) | the sample must run, not install |
| `/etc` | read-only, minus a 24-entry allow cut (`SANDBOX_ETC_ALLOW`); `passwd` and `group` are shadowed by a 3-line fake database on every standard-home run | config visibility without credential files; the fake identity prevents host-user leaks |
| `$HOME` | *new*, empty (`--tmpfs`) for detonate; for a persistent **app/browser** the real user home bound at its own host path so `~/.config` resolves identically; a hostile `persistent` detonate TOML still gets the private per-policy folder, never the real home | user's real settings stay reachable for trusted tools, untrusted samples keep their blank life |
| `/etc/passwd`, `/etc/group` | faked (any run whose home shows up as `/home/corebytes`): `root`, the current uid as `corebytes`, `nobody` — written to `APPS_DIR/fake-etc` on run start and mounted last so they shadow the real files | a sample that runs `id -un` or greps `/etc/passwd` learns nothing: no analyst name, no host accounts (ftp, ubuntu, service users) |

| `$HOME` | *new*, empty (`--tmpfs`) for detonate; for a persistent **app/browser** the real user home bound at its own host path so `~/.config` resolves identically; a hostile `persistent` detonate TOML still gets the private per-policy folder, never the real home | user's real settings stay reachable for trusted tools, untrusted samples keep their blank life |
| `/tmp` | private tmpfs, per run | the classic dropzone, isolated |
| `/dev` | `null` + `urandom` + `random` only | no device tree, no `kmsg`, no listeners |
| `/proc` | fresh procfs | `ps`-style fake states reveal nothing of the host |

## Reasoning that shaped the view

- **never bind-mount sensitive state implicitly.** A prior draft exposed
  `/run` and the host's `/etc/mtab` implicitly — since then every mount in
  the list is either *explicit* (raw argv, full inspection) or *absent*.
  The mount table summary printed above is complete, not raw.
- **the sample's home is empty by default** — the sample gets a *blank life*
  (`APPS_DIR` for persisted artefacts, its own per-file key): with a
  remapped real home, second runs of the same bytes could find first-run
  persistence and behave "better" than reality — the blank home is what
  makes the same file behave flexibly and freshly (the two-run-resistance
  property the cache story depends on).
- **the corebytes identity is forged, not the uid** — bwrap's `--unshare-user`
  keeps the numeric uid (1000 typically), so identity is asserted through
  the resolver, not through uid changes: `.config` files and sockets stay
  readable exactly as on the host, only the *names* change (`corebytes`
  instead of the analyst). A trusted persistent app/browser keeps the
  real user database instead — it already owns the real home at its own
  path, and GUI programs resolve their own username through it.
- **the decoy dirs are readable data from `/tmp`** — this view is the world
  from the sample's perspective; it earns no access to the host's working
  set (`/mnt`, `/media`, `/opt`, `/workspace`) — see
  `docs/workflows/full-trip-service-sync.md`'s bwrap argv for the
  full/default path sequence.
