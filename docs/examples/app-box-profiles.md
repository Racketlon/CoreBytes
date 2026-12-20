# App-box profiles

A **profile** is a declarative TOML file describing how one everyday app is
boxed: its binary, the host paths it may see, whether it gets network and
devices, and its resource caps. Running it:

```bash
corebytes run --profile firefox            # an official (shipped) profile
corebytes run --profile myapp -- --flag    # extra args after -- go to the app
```

- **Loader / validator:** `src/corebytes/appbox/profile.py` (fail-closed —
  unknown keys rejected, paths must be absolute with no `..`, out-of-range
  limits refused; a bad profile never loosens confinement).
- **Where they live:** your own under `~/.corebytes/profiles/<os>/<name>.toml`
  (these win), official ones ship in-repo under `profiles/<os>/`.
- `<os>` is `linux` or `windows`; `corebytes run` picks the folder for the
  running OS automatically.
- Deep dive: [appbox/app-boxes.md](../appbox/app-boxes.md).

> A profile is **untrusted data**. It can *narrow* what an app sees; it can never
> grant more than the backend allows, pick a verdict, or mark itself trusted.

---

## The full schema (every field)

`schema_version` **must** be `1`. `name` is the box id (also the folder under
`~/.corebytes/boxes/`): lowercase `a-z`, `0-9`, `-`, ≤ 64 chars, no leading `-`.

```toml
schema_version = 1
name           = "myapp"          # box id: a-z 0-9 - only
display_name   = "My App"         # human-facing label
binary         = "myapp"          # name on PATH, or an absolute path
source         = "user"           # "user" or "official" (official = signed)

[filesystem]                      # host paths the box may see (least privilege)
read_only  = ["/usr", "/etc/fonts"]   # absolute, no ".." ; "~" is expanded
read_write = []                       # absolute, no ".."

[network]
mode      = "off"                 # "on" | "off" | "allowlist"
# allowlist = ["example.com"]     # REQUIRED iff mode = "allowlist"; else omit

[devices]                         # all default false (least privilege)
gpu   = false
audio = false
input = false                     # keyboard/mouse/joystick

[dbus]
names = []                        # permitted D-Bus names (Linux)

[limits]                          # bounds from configs.py (see below)
memory_mb   = 1024                # 16 .. 65536  (MiB)
pids        = 128                 # 1 .. 4096
cpu_percent = 100                 # 1 .. 100  (% of one core)

[display]
prefer_wayland = true             # use Wayland when available
allow_x11      = false            # X11 lets an app read other windows/keystrokes
```

| Section | Key | Type | Allowed |
|---|---|---|---|
| top | `schema_version` | int | `1` |
| top | `name` | str | `a-z 0-9 -`, 1–64, no leading `-` |
| top | `binary` | str | non-empty (name or absolute path) |
| top | `source` | str | `user`, `official` |
| `[network]` | `mode` | str | `on`, `off`, `allowlist` |
| `[network]` | `allowlist` | list[str] | required iff `mode="allowlist"` |
| `[filesystem]` | `read_only` / `read_write` | list[str] | absolute paths, no `..` |
| `[devices]` | `gpu`/`audio`/`input` | bool | default `false` |
| `[limits]` | `memory_mb` | int | 16 … 65536 |
| `[limits]` | `pids` | int | 1 … 4096 |
| `[limits]` | `cpu_percent` | int | 1 … 100 |
| `[display]` | `prefer_wayland`/`allow_x11` | bool | — |

---

## Recipes

### An offline tool (no network, no devices)

The hardest everyday box: give it the system libs to run and nothing else.

```toml
schema_version = 1
name = "pdftool"
display_name = "PDF tool"
binary = "/usr/bin/some-pdf-tool"
source = "user"
[filesystem]
read_only = ["/usr", "/etc/fonts"]
read_write = ["~/Documents/pdf-out"]   # one folder it may write
[network]
mode = "off"
[devices]
gpu = false
audio = false
input = false
[dbus]
names = []
[limits]
memory_mb = 2048
pids = 256
cpu_percent = 100
[display]
prefer_wayland = true
allow_x11 = false
```

### A browser (network on, GPU + audio, profile stays in the box)

See the shipped `profiles/linux/firefox.toml`. A boxed browser keeps its whole
profile (history, cookies, logins) inside `~/.corebytes/boxes/<name>/`, never
your real `~/.mozilla`.

```toml
schema_version = 1
name = "firefox"
display_name = "Firefox"
binary = "firefox"
source = "official"
[filesystem]
read_only = ["/usr", "/etc/fonts", "/etc/ssl", "/etc/mime.types"]
read_write = []
[network]
mode = "on"
[devices]
gpu = true
audio = true
input = false
[dbus]
names = ["org.freedesktop.Notifications"]
[limits]
memory_mb = 4096
pids = 1024
cpu_percent = 100
[display]
prefer_wayland = true
allow_x11 = false
```

### Network allowlist (only these hosts)

`mode = "allowlist"` **requires** a non-empty `allowlist`; any other mode with a
stray `allowlist` is rejected (the loader never silently ignores intent).

```toml
[network]
mode = "allowlist"
allowlist = ["api.example.com", "cdn.example.com"]
```

> On **Windows** the allowlist is not yet enforceable, so `corebytes run` on a
> Windows profile with `mode="allowlist"` **fails closed** (refuses rather than
> granting full network). Use `on` or `off` on Windows for now.

### Windows (Chrome)

See the shipped `profiles/windows/chrome.toml`. `binary` is an absolute Windows
path (a TOML *literal* string so backslashes are not escapes):

```toml
schema_version = 1
name = "chrome"
display_name = "Google Chrome"
binary = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
source = "official"
[filesystem]
read_only = []        # Sandboxie lets a boxed process read the real system
read_write = []       # and virtualises every write into the box
[network]
mode = "on"
[devices]
gpu = true
audio = true
input = true
[dbus]
names = []
[limits]
memory_mb = 4096
pids = 1024
cpu_percent = 100
[display]
prefer_wayland = true
allow_x11 = false
```

> **Windows gap (documented, not hidden):** the box *isolation* is enforced by
> Sandboxie, but the `[limits]` are not applied yet (that needs the Windows
> privileged helper, still on the roadmap). `corebytes run` prints a note saying
> so. Isolation is the security boundary; a resource cap is not.

---

## Add your own profile

```bash
mkdir -p ~/.corebytes/profiles/linux
$EDITOR ~/.corebytes/profiles/linux/myapp.toml     # paste a recipe above
corebytes run --profile myapp
```

A profile under `~/.corebytes/profiles/<os>/` **shadows** a shipped one of the
same name, so you can harden an official profile without editing the repo.
