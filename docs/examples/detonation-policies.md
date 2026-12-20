# Detonation policies

A **policy** is how CoreBytes confines an *untrusted sample* while it is
analysed/detonated. It is a different system from [app-box
profiles](app-box-profiles.md) — different folder, schema and network words.

- **Create/edit with:** `corebytes --policy <target>` — where `<target>` is the
  thing you are writing a policy *for*, resolved exactly like a file you'd
  analyse: a program name on your `PATH`, or a path to a file.

  ```bash
  corebytes --policy firefox                 # policy for the firefox on PATH
  corebytes --policy /path/to/sample.elf      # policy for this specific file
  ```

  `--policy` is a flag that switches `corebytes <target>` from *analyse* to
  *edit its policy*. It opens the interactive editor; approving **writes the
  companion TOML and its `.trusted` marker for you**. (The GUI equivalent is
  "Save app policy".) You never pass the `.toml` path to `--policy` — you pass
  the app/sample.
- **Where it lands:** `~/.corebytes/sandbox/<stem>.toml`, named after the
  resolved target's **stem** — `firefox` → `~/.corebytes/sandbox/firefox.toml`;
  `/path/to/sample.elf` → `~/.corebytes/sandbox/sample.toml`.
- **Loaders (fail-closed):** `sandbox/policy.py` (shared) + `sandbox/linux/policy.py`
  + `sandbox/windows/policy.py`. Any key outside the platform's known set is
  rejected; `name` is required.
- Deep dive: [sandbox/policy.md](../sandbox/policy.md).

> **The one rule that matters:** a hand-edited policy TOML does **nothing** on
> its own. Without a matching `.trusted` marker (below) `resolve_policy()`
> clamps every field back to the hardest `detonate` policy. You cannot relax
> confinement by editing a file; you relax it by *approving* it through
> CoreBytes, which records a hash of exactly what you approved.

---

## The three intents

`intent` picks the baseline (`INTENTS = ("detonate", "app", "browser")`):

| intent | For | network | home_mode | caps | trace |
|---|---|---|---|---|---|
| `detonate` | untrusted sample (the default, hardest) | `none` | `tmpfs` (thrown away) | hard limits | on |
| `app` | a trusted *offline* tool | `none` | `persistent` | caps dropped so a normal tool isn't killed | — |
| `browser` | a trusted GUI program needing the net | `host` | `persistent` | gui/audio/dbus on | — |

The shipped `detonate`/`app`/`browser` baselines are built **in code**
(`default_policy(intent)` per platform) — there are no example `.toml` files in
the repo; you create a companion only to deviate from the baseline.

---

## Fields

### Shared (both platforms)

| field | type | default | allowed |
|---|---|---|---|
| `name` | str | (required) | non-empty; no `/ \ NUL`, no control chars, not `.`/`..` |
| `intent` | str | `detonate` | `detonate`, `app`, `browser` |
| `home_mode` | str | `tmpfs` | `tmpfs`, `persistent` |
| `timeout` | int | `30` | `>= 0` (0 = unlimited) |

### Linux (`LINUX_POLICY_KEYS`)

| field | type | default | allowed / notes |
|---|---|---|---|
| `network` | str | `none` | `none`, `host` |
| `fs_read` | list[str] | `[]` | host paths read-only inside (`~` expanded) |
| `fs_write` | list[str] | `[]` | host paths read-write inside |
| `gui` | bool | `false` | expose X11/Wayland + GPU |
| `audio` | bool | `false` | expose PipeWire/PulseAudio |
| `dbus` | bool | `false` | filtered session bus |
| `dbus_talk` | list[str] | `[]` | D-Bus names allowed when `dbus=true` |
| `seccomp` | str | `denylist` | `off`, `denylist`, `allowlist` |
| `no_new_userns` | bool | `true` | block nested user namespaces |
| `memory_mb` | int | `1024` | `>= 0` (0 = unlimited) |
| `pids_max` | int | `128` | `>= 0` |
| `cpu_percent` | int | `200` | `>= 0` (% — 200 = two cores) |

### Windows

Windows understands the shared skeleton only (plus `drop_admin`, which is set by
the baseline, not read from TOML). `network="none"` becomes Sandboxie
`NetworkAccess=*,Block`; `trace` tails Sysmon.

---

## Example: a relaxed policy for firefox

Open the editor for the `firefox` on your `PATH`:

```bash
corebytes --policy firefox
```

The editor walks the fields and, **on approval**, writes
`~/.corebytes/sandbox/firefox.toml` (named after the resolved binary's stem) plus
its `.trusted` marker. The TOML it writes for a `browser` policy looks like this
(this is the real on-disk layout — the header is literal):

```toml
# CoreBytes sandbox policy
# Edit with:  corebytes --policy <file>
name = "firefox"
intent = "browser"
network = "host"
fs_read = [ "/usr", "/etc/fonts", "/etc/ssl" ]
fs_write = [ "~/Downloads" ]
home_mode = "persistent"
gui = true
audio = true
dbus = true
dbus_talk = [ "org.freedesktop.Notifications" ]
seccomp = "denylist"
trace = true
no_new_userns = true
memory_mb = 0
pids_max = 1024
cpu_percent = 0
timeout = 0
```

For a one-off sample instead of a named app, point `--policy` at the file:

```bash
corebytes --policy /path/to/sample.elf      # edits ~/.corebytes/sandbox/sample.toml
```

**Hand-editing the `.toml` afterwards is not enough.** The `.trusted` marker
records the SHA256 of exactly the bytes you approved:

```
trusted by user configuration
sha256=<hash of the approved bytes>
```

Change one byte of the `.toml` and the hash no longer matches, so on the next run
`resolve_policy()` distrusts it and clamps back to the hard `detonate` policy —
fail closed. To relax confinement you must re-approve through `corebytes
--policy <target>`, never by editing the file directly. (A legacy marker with no
`sha256=` line also counts as untrusted.)

> Even an approved, relaxed policy never makes a sample "safe": observed sandbox
> behaviour and network reputation still drive the verdict, and the human gate
> still asks before anything runs. A policy decides *how* a sample is confined,
> never *whether* it is malicious.
