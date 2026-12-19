# Sandbox: filesystem view (`sandbox/linux/filesystem.py`)

The layer that answers "what does the detonated sample see?".

## The view

| Path | Access | Why |
|---|---|---|
| `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin` | read-only (`SANDBOX_RUNTIME_ROOTS`) | the sample must run, not install |
| `/etc` | read-only, minus a 24-entry allow cut (`SANDBOX_ETC_ALLOW`); `passwd` and `group` are shadowed by a 3-line fake database on every standard-home run | config visibility without credential files; the fake identity prevents host-user leaks |
| `$HOME` | *new*, empty (`--tmpfs`) for detonate; for a persistent **app/browser** the real user home bound at its own host path so `~/.config` resolves identically; a hostile `persistent` detonate TOML still gets the private per-policy folder, never the real home | user's real settings stay reachable for trusted tools, untrusted samples keep their blank life |
| `/etc/passwd`, `/etc/group` | faked (any run whose home shows up as `/home/corebytes`): `root`, the current uid as `corebytes`, `nobody` — written to `APPS_DIR/fake-etc` on run start and mounted last so they shadow the real files | a sample that runs `id -un` or greps `/etc/passwd` learns nothing: no analyst name, no host accounts (ftp, ubuntu, service users) |
| `/tmp` | private tmpfs, per run | the classic dropzone, isolated |
| `/dev` | `null` + `urandom` + `random` only | no device tree, no `kmsg`, no listeners |
| `/proc` | fresh procfs | `ps`-style fake states reveal nothing of the host |

## The view at a glance

```mermaid
flowchart TD
  subgraph host["host filesystem"]
    SYS["/usr /lib /lib64 /bin /sbin<br/>(SANDBOX_RUNTIME_ROOTS)"]
    ETC["/etc (full)"]
    HOMEH["real $HOME"]
    SAMPLE["sample file + policy.fs_read paths"]
    WRITE["policy.fs_write paths"]
  end
  subgraph box["what the sample sees"]
    direction TB
    RSYS["runtime trees — read-only<br/>(run, not install)"]
    RETC["/etc — read-only, only the 24<br/>SANDBOX_ETC_ALLOW entries<br/>(ld.so, nss, tls, fonts…)"]
    FAKE["/etc/passwd + /etc/group — faked,<br/>3 lines, bound last → 'corebytes' user"]
    BHOME["$HOME — tmpfs blank (detonate)<br/>or real home bound (trusted app/browser)"]
    DEV["/dev — null + urandom + random only"]
    PROC["/proc — fresh procfs"]
    TMP["/tmp + /dev/shm — private tmpfs"]
    RRO["sample + fs_read — read-only<br/>(binary loads, siblings absent)"]
    RRW["fs_write — read-write (explicit)"]
    DEC["decoy Documents/Photos — read-only<br/>(traced detonate only)"]
  end
  SYS -->|--ro-bind-try| RSYS
  ETC -->|"allow-cut"| RETC
  ETC -.->|shadowed last| FAKE
  HOMEH -->|"detonate: not bound"| BHOME
  HOMEH -->|"persistent app/browser: bound at host path"| BHOME
  SAMPLE -->|--ro-bind-try| RRO
  WRITE -->|--bind-try| RRW
```

The one grant that cannot be dropped is the sample's own file (read-only):
without it nothing executes. Everything else is absent unless the policy
names it, and a detonate run never gets the sample's *siblings* — only the
file itself (finding #23).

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
