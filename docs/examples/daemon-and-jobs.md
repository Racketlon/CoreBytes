# Daemon & scheduled jobs

How to run CoreBytes in the background, and how to supervise it. This page is
explicit about **what ships today** versus **what is roadmap** — don't wire a
production job against a feature that isn't built yet.

- Deep dive: [daemon/daemon.md](../daemon/daemon.md).

---

## `corebytes daemon` — ships today

An **unprivileged, static-only triage-and-notify** service
(`src/corebytes/daemon/`):

- Watches your download folders, and on each **new** file runs the *static*
  analysis stage, then raises a desktop notification. It baselines existing
  files at start — it reacts to new downloads, it is not a bulk scanner.
- Four outcomes: `FLAGGED`, `CLEAN` ("no red flags" — never "safe"),
  `NEEDS_ATTENTION`, `SKIPPED_LARGE`.
- **Never detonates, never decides a verdict of its own, never touches the
  network** (CLAUDE.md invariants 2, 4, 10). Fail-soft: one bad file is skipped,
  not fatal. Clean SIGTERM/SIGINT shutdown so it can be supervised.

```bash
corebytes daemon          # run in the foreground (Ctrl-C to stop)
```

Tunables (in `config/configs.py`; `daemon_poll_interval` is also a runtime
[setting](settings.md)):

| constant | default | meaning |
|---|---|---|
| `DAEMON_WATCH_FOLDERS` | `(~/Downloads,)` | folders watched |
| `DAEMON_POLL_INTERVAL_SECONDS` | `5.0` (floor 1.0) | poll cadence |
| `DAEMON_SKIP_SUFFIXES` | in-progress download suffixes | files ignored while downloading |
| `DAEMON_MAX_TRIAGE_BYTES` | `256 MiB` | above this → `SKIPPED_LARGE` |
| `DAEMON_SEEN_PATH` | `~/.corebytes/daemon/seen.json` | the "already triaged" record |

### Supervise it with a systemd **user** unit (you write this)

CoreBytes does **not** ship a daemon unit — only the privileged helper unit
below ships. Because the daemon shuts down cleanly, a plain user unit you create
yourself works well. Save as `~/.config/systemd/user/corebytes-daemon.service`:

```ini
[Unit]
Description=CoreBytes downloads triage (unprivileged, static-only)
After=graphical-session.target

[Service]
Type=simple
ExecStart=%h/.local/bin/corebytes daemon
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now corebytes-daemon.service
systemctl --user status corebytes-daemon.service
```

> It stays a **user** unit on purpose: the daemon never needs root (it only runs
> the static stage). Never run it as a system/root service.

---

## The privileged helper unit — ships (Linux)

The one systemd unit in the repo is for the **root helper**, not the daemon:
`packaging/linux/corebytes-helper.service` (with `README.md` and
`helper.conf.example`). It runs the cgroup-v2 manager on
`/run/corebytes/helper.sock` — a fixed menu of typed operations, never a shell
(CLAUDE.md invariant 11). Install it per `packaging/linux/README.md`; the GUI and
the app-box launcher talk to it over the socket. See
[sandbox/helper.md](../sandbox/helper.md).

---

## Run a service in an app box with `systemctl` (apache2) — works today

You can supervise a **long-running service inside a CoreBytes app box** with a
systemd **user** unit right now: the unit's `ExecStart` is just a `corebytes run
--profile …` that stays in the foreground, and the Linux helper (above) places
the box's cgroup. The recipe below runs apache2, boxed, and was verified
end-to-end (`systemctl --user start` → the box serves → `stop`).

**1. A self-contained apache2 config** (`~/apache2box/conf/apache.conf`). All
paths absolute (the same file works in and out of the box), a non-privileged
port, and — the gotcha that only shows up when you run it — **do not
`LoadModule` a module your apache2 compiled in**. Check yours first:

```bash
apache2 -l        # lists built-ins; on Debian log_config & unixd are built-in
```

```apache
ServerName localhost
ServerRoot "/home/you/apache2box/www"
TypesConfig "/etc/mime.types"
Listen 127.0.0.1:8081
PidFile "/home/you/apache2box/run/apache.pid"
Mutex   "file:/home/you/apache2box/run"
ErrorLog "/home/you/apache2box/run/error.log"
CustomLog "/home/you/apache2box/run/access.log" common
DocumentRoot "/home/you/apache2box/www"
DirectoryIndex index.html
# LoadModule only the NON-built-in modules (mod_log_config/mod_unixd are built-in):
LoadModule mpm_prefork_module /usr/lib/apache2/modules/mod_mpm_prefork.so
LoadModule authn_core_module  /usr/lib/apache2/modules/mod_authn_core.so
LoadModule authz_core_module  /usr/lib/apache2/modules/mod_authz_core.so
LoadModule dir_module         /usr/lib/apache2/modules/mod_dir.so
LoadModule mime_module        /usr/lib/apache2/modules/mod_mime.so
<Directory "/home/you/apache2box/www">
    Require all granted
</Directory>
```

**2. The profile** (`~/.corebytes/profiles/linux/apache2.toml`). Bind in only the
config, the web root (read-only) and a small writable runtime dir — nothing of
your real home. `network = "on"` shares the host loopback so the service is
reachable at `127.0.0.1:8081`.

```toml
schema_version = 1
name = "apache2"
display_name = "Apache2 (boxed)"
binary = "/usr/sbin/apache2"
source = "user"
[filesystem]
read_only = ["/usr", "/etc/mime.types",
             "/home/you/apache2box/conf", "/home/you/apache2box/www"]
read_write = ["/home/you/apache2box/run"]
[network]
mode = "on"
[devices]
gpu = false
audio = false
input = false
[dbus]
names = []
[limits]
memory_mb = 512
pids = 128
cpu_percent = 100
[display]
prefer_wayland = false
allow_x11 = false
```

Apache2 takes its config and foreground flag as args after `--`. Test the launch
directly first:

```bash
corebytes run --profile apache2 -- -D FOREGROUND -f /home/you/apache2box/conf/apache.conf &
curl -s http://127.0.0.1:8081/        # served from inside the box
```

**3. The systemd user unit** (`~/.config/systemd/user/corebytes-apache2.service`):

```ini
[Unit]
Description=Apache2 served from inside a CoreBytes app box
After=default.target

[Service]
Type=simple
ExecStart=%h/.local/bin/corebytes run --profile apache2 -- -D FOREGROUND -f %h/apache2box/conf/apache.conf
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemd-analyze --user verify ~/.config/systemd/user/corebytes-apache2.service
systemctl --user daemon-reload
systemctl --user start corebytes-apache2
systemctl --user is-active corebytes-apache2       # -> active
curl -s http://127.0.0.1:8081/                     # -> your page, from the box
systemctl --user stop corebytes-apache2
```

> **Notes from actually running this.** (a) It is a **user** unit — the service
> itself needs no root; only the one-time helper install does. (b) `systemctl
> --user` needs a user systemd instance (a desktop session, or `loginctl
> enable-linger <you>` for a headless box). (c) The box binds *only* the three
> paths above, so an exploited apache2 cannot read the rest of your home — but an
> app box that merely *launches* is not the same as one *tested for isolation*;
> prove the containment before you rely on it. (d) `systemctl start apache2`
> *inside* the box (a full init) is **not** what this is — a CoreBytes app box
> runs one foreground binary, not systemd.

---

## Sandboxed scheduled jobs — ROADMAP (not yet)

Running an arbitrary command *inside an app box on a schedule* — a systemd
`.timer` whose `ExecStart` is `corebytes run --profile <name> -- <cmd>`, or a
Windows Task Scheduler task launching into the box — is **planned, not shipped**
(see `TODO.md`, Phase 4). There is no `.timer`, no job template, and no Windows
Task Scheduler file in the repo today.

If you want a crude stop-gap now, you can already point a **user** `.timer` at
`corebytes run --profile <name>` yourself (the launcher is real) — but treat it
as your own glue, not a supported feature, and remember the Windows app box does
not yet enforce resource limits (see [app-box-profiles.md](app-box-profiles.md)).

> Don't document or build against the roadmap items as if they exist. When the
> job system lands it will have its own files and its own tests; until then,
> only `corebytes daemon` and the helper unit above are real.
