# App boxes: persistent, profile-defined sandboxes for everyday apps

An **app box** is a long-lived sandbox for software you actually want to *use* —
Spotify, Obsidian, Steam, Firefox — rather than detonate. A declarative TOML
**profile** says what one app may touch; the loader validates that profile as
untrusted data and refuses anything it cannot make safe, and the backend turns
the resolved profile into a confined, resource-capped process whose writable
state lives only under `~/.corebytes/boxes/<name>/`, never your real home. This
page is the contributor map of `src/corebytes/appbox/`: the profile format, the
fail-closed loader, the Linux and Windows backends, the launch pipeline, the
status registry and the advisory preflight — and how each respects the CLAUDE.md
§2 invariants.

**Related docs:** [sandbox overview](../sandbox/sandbox.md) ·
[policy & fail-closed resolution](../sandbox/policy.md)

- Code: `src/corebytes/appbox/` (`profile.py`, `backend_linux.py`,
  `backend_windows.py`, `launcher.py`, `registry.py`, `preflight.py`) +
  `rust/corebytes_box_launcher/` (the Windows minimal-env launcher) and the
  Phase 2 privileged helper (`rust/corebytes_helper/`, used over
  `sandbox/helper_client.py`).
- Profiles: `profiles/<os>/<name>.toml` (the shipped `profiles/linux/` set).
- Config: `config/configs.py` (`PROFILE_*_MIN/MAX`, tunable bounds) and
  `config/constants.py` (`BOXES_DIR`, `PROFILE_SCHEMA_VERSION`, `BOX_HOSTNAME`,
  `APP_BOX_PREFIX`, `BOX_NAME_MAX`, `HELPER_CGROUP_ROOT`, fixed).

---

## 1. What an app box is — and how it differs from a detonation

CoreBytes has **two** ways to run a binary, and they are deliberately different
mechanisms wearing the same confinement stack:

| | One-shot detonation | App box |
|---|---|---|
| Purpose | *analyse* a suspicious sample | *use* a trusted-but-limited everyday app |
| Lifetime | disposable: box wiped after the run (`AutoDelete` / tmpfs home) | **persistent**: state kept across launches |
| State | nothing survives | `~/.corebytes/boxes/<name>/home` (bound in as the app's `$HOME`) |
| Decision | the **human gate** confirms, then `cli/verdict.py` judges the evidence | no verdict: it is not analysis, it is confined launching |
| Policy source | per-file companion policy + `.trusted` marker, else clamp to `detonate` | a declarative **profile** (`appbox/profile.py`) |
| Default stance | hardest policy unless trusted | least privilege: nothing exposed unless the profile asks |

An app box is *not* a weaker detonation: it reuses the same rootless bubblewrap
(Linux) / Sandboxie-Plus (Windows) confinement and the same privileged helper for
cgroup/Job-Object resource caps. What changes is the **source of the grants**
(the profile's declared `read_only`/`network`/`devices` rather than an analysis
policy) and the **lifetime** (a box that keeps the app's config instead of
throwing it away). A boxed Firefox keeps its whole profile under
`~/.corebytes/boxes/firefox/home` instead of `~/.mozilla`, so a malicious
extension never reaches the rest of your account.

> **Profile (app box) vs. Policy (detonation) — two separate TOML systems.**
> `appbox/profile.py` (`Profile`) is *not* `sandbox/policy.py` (`Policy`). A
> detonation **policy** is a per-file permission sheet resolved against a
> `.trusted` marker and clamped to `detonate` when unmarked
> ([policy.md](../sandbox/policy.md)); an app-box **profile** is a standalone,
> named description of one everyday app. They share a shape (declarative TOML,
> unknown-key rejection, fail-closed loading) and a mechanism (the privileged
> helper's cgroup/Job-Object caps), and the detonation `INTENTS` vocabulary
> already carries `app`/`browser` names, but the two loaders and dataclasses are
> independent. Do not route one through the other.

---

## 2. The profile format (`appbox/profile.py`)

A profile is one TOML file. The loader (`load_profile`) reads it, parses it,
validates **every** field and returns a frozen `Profile`; it launches nothing.
Profiles are untrusted data (CLAUDE.md §9), so the loader is strict on purpose:
an unknown key, a bad value or an unsafe path is a hard error, never a silent
default (which could weaken confinement without a sign).

### 2.1 Schema

Top level:

| Key | Type | Required | Meaning / rule |
|---|---|---|---|
| `schema_version` | int | yes | Must equal `PROFILE_SCHEMA_VERSION` (`1`). A different version is a parse error, never guessed at. |
| `name` | string | yes | The box id. Reused as the cgroup instance id **and** the box folder, so constrained to the helper's allowlist: ASCII `a-z`, `0-9`, `-` only; non-empty; no leading `-`; ≤ 64 chars (`_NAME_MAX_LEN`). |
| `display_name` | string | yes | Human-facing label (shown in box titles). |
| `binary` | string | yes | The app's binary — a bare name resolved on `PATH`, or an absolute path. Non-empty, no NUL. |
| `source` | string | yes | `"official"` (shipped/signed) or `"user"`. Any other value is rejected. |

Tables:

| Table | Key | Type | Default | Meaning / rule |
|---|---|---|---|---|
| `[filesystem]` | `read_only` | list of paths | `[]` | Host paths bound **read-only** into the box. |
| | `read_write` | list of paths | `[]` | Host paths bound **read-write**. |
| `[network]` *(required)* | `mode` | string | — | `"on"`, `"off"`, or `"allowlist"`. |
| | `allowlist` | list of strings | `[]` | Hosts permitted; **only** valid when `mode="allowlist"`, and **required** then. |
| `[devices]` | `gpu` | bool | `false` | Expose `/dev/dri`. |
| | `audio` | bool | `false` | Expose PipeWire/PulseAudio sockets. |
| | `input` | bool | `false` | Expose `/dev/input` (keyboard/mouse/joystick). |
| `[dbus]` | `names` | list of strings | `[]` | D-Bus names the box may talk to (bound only via a filtered proxy socket). |
| `[limits]` *(required)* | `memory_mb` | int | — | Memory cap (MiB). Bounded `[PROFILE_MEMORY_MB_MIN, MAX]` = `[16, 65536]`. |
| | `pids` | int | — | Max processes. Bounded `[PROFILE_PIDS_MIN, MAX]` = `[1, 4096]`. |
| | `cpu_percent` | int | — | CPU cap, % of one core. Bounded `[PROFILE_CPU_PERCENT_MIN, MAX]` = `[1, 100]`. |
| `[display]` | `prefer_wayland` | bool | `true` | Bind the Wayland socket when present (Wayland confines a window to itself). |
| | `allow_x11` | bool | `false` | Permit X11 — which lets an app read other windows and keystrokes; the CLI prints a warning. |

`[network]` and `[limits]` have required scalar keys, so in practice a profile
must declare both. `[filesystem]`, `[devices]`, `[dbus]` and `[display]` are
optional — an absent table is treated as empty and its keys fall back to the
least-privilege defaults above.

### 2.2 Fail-closed rules the loader enforces

Every one of these raises `ProfileError`, and a profile is **never** partially
accepted (`_from_mapping` builds the whole thing or nothing):

- **Unknown keys** at the top level or in any table are rejected (`_reject_unknown`)
  — a typo that would otherwise silently drop a grant fails loudly instead.
- **Schema mismatch** (`schema_version != 1`) is a parse error.
- **Wrong type** is rejected per field. Notably a TOML `true`/`false` is *not*
  accepted where an int is required (`bool` is a subclass of `int` in Python, so
  `_int` rejects it explicitly).
- **`name`** must satisfy the instance-id allowlist (§2.1); an empty, over-long,
  leading-`-` or bad-character name is refused.
- **`source`** must be `official` or `user`.
- **`network`** consistency: `allowlist` mode with no hosts is refused, and an
  `allowlist` set under `on`/`off` mode is refused (a stray one is a mistake, not
  silently ignored).
- **`limits`** must fall inside the configured bounds (`_bounded`).
- **Paths** (`_paths`): each entry is expanded (`~`), then rejected if it
  contains a `..` component or is not absolute. The loader never silently
  rewrites a traversal — it refuses it, so a profile cannot reach outside what it
  names.
- A missing file, invalid TOML or bad UTF-8 is a `ProfileError`.

### 2.3 Annotated example

```toml
# ~/.corebytes/profiles/linux/obsidian.toml  (an app box for Obsidian)
schema_version = 1            # must be 1; anything else is refused
name = "obsidian"             # a-z 0-9 - only: cgroup id + box folder name
display_name = "Obsidian"     # shown in the box title
binary = "obsidian"           # resolved on PATH inside the box
source = "official"           # "official" (signed) or "user"

[filesystem]
# The box's own writable home is bound by the backend at /home/obsidian;
# it is NOT listed here, so a profile can never aim writes at the real home.
read_only  = ["/usr", "/etc/fonts"]   # extra read-only host paths
read_write = []                        # extra read-write paths (none)

[network]
mode = "off"   # community plugins are untrusted code; no network by default

[devices]
gpu = true     # all three default to false (least privilege)
audio = false
input = false

[dbus]
names = ["org.freedesktop.Notifications"]   # nothing broader than it needs

[limits]
memory_mb = 2048   # bounded [16, 65536]
pids = 512         # bounded [1, 4096]
cpu_percent = 100  # bounded [1, 100]

[display]
prefer_wayland = true   # Wayland confines the window to itself
allow_x11 = false       # X11 would let it read other windows/keystrokes
```

A real user path (a vault, a media folder, a Downloads directory) is added to
`read_write` **per install** by the GUI/CLI, never hard-coded in a shipped
profile — CLAUDE.md §6 (no real user paths in the repo). The shipped
`profiles/linux/*.toml` set (Discord, Firefox, GIMP, Obsidian, Spotify, Steam,
VLC) are the worked reference for sensible least-privilege grants.

---

## 3. The launch pipeline (`appbox/launcher.py`)

`corebytes run --profile <name> [-- <args>]` is the entry point
(`cli/entry.py` → `appbox.launcher.run_cli` → `launch`). `resolve_profile_path`
finds `<name>.toml` under `USER_PROFILES_DIR/<platform>/` first, then
`OFFICIAL_PROFILES_DIR/<platform>/` (user profiles win). The current launcher is
Linux; `run_cli` resolves the `linux` subfolder.

```mermaid
flowchart TD
  A["corebytes run --profile name"] --> B["resolve_profile_path()<br/>user profiles, then official"]
  B --> C["load_profile() — validate all fields (fail closed)"]
  C --> D["preflight: userns_restriction_hint()<br/>(advisory warning only)"]
  D --> E["build_bwrap_command()<br/>fails closed on a layer not built (allowlist)"]
  E --> F["helper.start_sandbox(name, limits)<br/>create + delegate the cgroup"]
  F --> G["gated spawn: /bin/sh blocks on a FIFO<br/>env = scrubbed (never os.environ)"]
  G --> H["helper.attach_process(name, pid)<br/>root migrates the pid into the cgroup"]
  H --> I["release() the gate → sh execs bwrap (same pid)"]
  I --> J["registry.record_launch(name)"]
  H -->|helper refuses| K["kill, release, stop_sandbox()<br/>→ LaunchError (never runs unconfined)"]
  F -->|helper error| K
  G -->|spawn fails| K
```

Order matters and every branch is fail-closed (invariants 8 and 9):

1. **Build the argv first.** `build_bwrap_command` refuses a profile that needs a
   layer that is not built yet (an `allowlist` network mode) *before* any state
   is created — refusing beats over-granting.
2. **Create the cgroup.** `helper.start_sandbox(name, **helper_limits(profile))`.
   A helper failure is fatal: the app is never run without its resource cap.
3. **Spawn gated, then migrate, then release.** The box's top process execs
   `/bin/sh`, which blocks reading a one-shot FIFO *before* it execs bubblewrap.
   The launcher now has the pid; the helper migrates that pid into the cgroup;
   only then is the gate released so `sh` execs bubblewrap in the **same pid**,
   so bubblewrap and every child it forks are capped from the first instruction.
   If placement fails, the gated process is killed, the gate opened (so nothing
   is left waiting), and the cgroup torn down.
4. **Record the launch** (`registry.record_launch`) — and *only* the launch,
   never an isolation claim (§5).

**Why the helper does the migration.** cgroup v2 forbids an unprivileged process
from moving a task across the hierarchy (from the user's `user.slice` into the
box's cgroup under `corebytes.slice`) without write access to their common
ancestor, which the box user does not have. So the root helper performs the move
over a local socket, but only after `attach_process` confirms the pid belongs to
the calling user (`sandbox/helper_client.py`). The gate is what guarantees the
placement happens *before* the app runs, with no window in which it executes
uncapped.

**Why the spawn environment is scrubbed.** `_gated_bwrap_spawn` starts the
wrapper with `bwrap_spawn_env()`, **not** `os.environ`. The gate shell execs
bwrap in the same pid, so bwrap becomes PID 1 inside the box and
`/proc/1/environ` is readable by the box uid; `--clearenv` scrubs the *app's*
env but not bwrap's own. Inheriting `os.environ` would leak CoreBytes' secrets
(the VirusTotal / Hybrid Analysis API keys) to anything that gets code execution
in the box — invariant 10. Only a `PATH` to find bwrap survives.

---

## 4. Backend dispatch — same pattern, two mechanisms

Each backend is a **pure translation layer**: a resolved `Profile` in, a command
line / settings / limit-dict out. Neither computes a verdict or picks a policy;
both are least-privilege (nothing unless the profile asks) and both **fail
closed** on a confinement layer that is not built yet. The split mirrors the
detonation sandbox (`sandbox/handler.py` dispatches to `linux/` or `windows/`).

| Concern | Linux (`backend_linux.py`) | Windows (`backend_windows.py`) |
|---|---|---|
| Namespaces + fs view | rootless **bubblewrap** (`--unshare-all --unshare-user`) | a persistent **Sandboxie-Plus** box section |
| Resource caps | **cgroup v2** via the helper (`helper_limits`) | **Job Object** via the Windows helper (`job_object_limits`) |
| Read-write grant | `--bind <path> <path>` | `OpenFilePath=<path>` |
| Read-only grant | `--ro-bind-try <path> <path>` | `ReadFilePath=<path>` |
| Drop privilege | `--cap-drop ALL` | `DropAdminRights=y` |
| Network off | no network namespace (not re-shared) | `NetworkAccess=*,Block` (+ WFP wall) |
| Network on | `--share-net` | box default (no block line) |
| Network allowlist | **fail closed** (`AppBoxError`) | **fail closed** (`AppBoxWindowsError`) |
| Hostname | `--hostname sandbox` (`BOX_HOSTNAME`), so the host name never leaks | Sandboxie box name (`APP_BOX_PREFIX` + safe name, ≤ `BOX_NAME_MAX`) |

### 4.1 Linux (`build_bwrap_command`)

Starts from a locked-down shell and adds *only* declared grants:

- `--unshare-all --unshare-user --die-with-parent --new-session`, `--clearenv`,
  a fresh `/proc`, `/dev`, and tmpfs `/dev/shm`, `/tmp`.
- Network: `--unshare-all` already severed it; `--share-net` is added back **only**
  when `mode="on"`. `mode="off"` leaves the box with no network namespace at all.
  Then `--cap-drop ALL`.
- A small read-only system view (`_RUNTIME_READONLY`: `/usr`, `/bin`, `/lib*`,
  `/etc/fonts`, `/etc/ssl`, `/etc/resolv.conf`, …), then a tmpfs `/home` with the
  box's persistent home bound in at `/home/<name>` — so no other user home is
  ever visible, and the box's writes land in `~/.corebytes/boxes/<name>/home`
  (`box_home`, created `0700`).
- Profile-declared `read_only` (`--ro-bind-try`) and `read_write` (`--bind`,
  creating the dir) paths — already resolved and validated by the loader.
- Display (`_grant_display`): the Wayland socket is bound when
  `prefer_wayland` and it exists; X11 is bound **only** when `allow_x11`.
  Devices: `/dev/dri` (gpu), PipeWire/Pulse sockets (audio), `/dev/input` (input).
- D-Bus: the filtered proxy socket is bound **only** when the profile names D-Bus
  services *and* a `dbus_socket` is supplied.
- `--seccomp @SECCOMP_FD@` is emitted when a compiled filter path is passed (the
  launcher substitutes the fd), and a clean environment is set with `--setenv`.

Two layers deliberately live elsewhere: **resource limits** are the helper's
cgroup job, not bubblewrap's; and **Landlock** + **network allowlisting** are not
yet expressible here, so a profile that needs them is refused rather than
silently granted full network.

### 4.2 Windows (`backend_windows.py`)

The Windows twin builds three things for a resolved profile and runs no
subprocess itself (so it is unit-testable on any OS; the live parts belong to the
launcher and the Windows helper, validated on the FlareVM guest):

- `box_settings` — the `Sandboxie.ini` section for a **persistent** box
  (deliberately **no** `AutoDelete`, unlike a detonation box), with
  `DropAdminRights=y`, the `NetworkAccess=*,Block` wall when `mode="off"`, and the
  profile's `read_write`/`read_only` paths as `OpenFilePath`/`ReadFilePath`.
- `build_start_command` — `Start.exe /box:<name> /silent <binary> <argv>` (no
  `cmd` wrapper, no `/wait`), matching the detonation launcher contract.
- `job_object_limits` — `memory_bytes` / `active_process_limit` / `cpu_percent`
  for the Windows helper's `set_limits`.

The Windows launch *orchestrator* (writing the box, assigning the Job Object,
enforcing WFP) is not built yet; `launcher.py` currently drives the Linux path.

---

## 5. The status registry (`appbox/registry.py`) — launched ≠ isolation-tested

Every box carries **two independent** states, and conflating them would be a
false safety claim (CLAUDE.md §9):

- **`launched`** — the box has started its app at least once.
- **`isolation_tested`** — the box's isolation has actually been *tested*.

A box that merely launches an app is **not** a box whose confinement has been
verified. The registry stores the two as separate fields and never derives one
from the other: `record_launch` flips `launched` on and **carries
`isolation_tested` through unchanged**; `record_isolation` sets the tested state
(with an optional `isolation_note`) and leaves `launched` alone. State is per box
at `~/.corebytes/boxes/<name>/status.json` (written atomically), and loads are
fail-soft — a missing or corrupt file reads as "nothing known yet", **never** as
launched or isolation-tested (fail closed).

```mermaid
stateDiagram-v2
  [*] --> Unknown: "no status.json (or corrupt) → blank, fail closed"
  Unknown --> Launched: "record_launch() — isolation_tested carried through"
  Launched --> Launched: "record_launch() again (updates last_launched)"
  Unknown --> IsolationTested: "record_isolation(tested=True)"
  Launched --> LaunchedAndTested: "record_isolation(tested=True) — launched preserved"
  IsolationTested --> LaunchedAndTested: "record_launch()"
  LaunchedAndTested --> LaunchedAndTested: "either call updates its own field only"
  note right of Launched
    launched=true does NOT imply
    isolation_tested. Never present
    "it launched" as "it is isolated".
  end note
```

`BoxRegistry.all()` lists one `BoxStatus` per box directory under the root, so a
UI can show both states side by side — and must label them distinctly.

---

## 6. Preflight (`appbox/preflight.py`) — advisory host checks

App boxes need bubblewrap to create an **unprivileged user namespace**. Some
hosts restrict that (Ubuntu 23.10+ with
`kernel.apparmor_restrict_unprivileged_userns=1` and no AppArmor profile for
bwrap, or a Debian kernel with `kernel.unprivileged_userns_clone=0`). There the
box **fails closed** — it never runs unconfined, which is correct — but bwrap's
raw error (`setting up uid map: Permission denied`) does not explain why.

`userns_restriction_hint()` turns that into one actionable, multi-line hint
(install an AppArmor profile, make bwrap setuid, or relax the kernel knob). It is
**advisory only**: `run_cli` prints it to stderr and the launch proceeds anyway.
The check never blocks, because the restriction can be lifted in ways it cannot
fully detect (a setuid bwrap — which it does check for and then stays silent —
or a bwrap AppArmor profile), and refusing a setup that would actually work would
be its own bug. The real safety guarantee stays with bwrap and the helper, not
with this hint.

```mermaid
flowchart TD
  A["userns_restriction_hint()"] --> B{"bwrap is setuid-root?"}
  B -->|yes| N["return None (restriction bypassed)"]
  B -->|no| C{"apparmor knob != 0<br/>OR userns_clone == 0?"}
  C -->|yes| H["return the hint (printed; launch still proceeds)"]
  C -->|no| N
```

---

## 7. How this fits the §2 invariants

- **Fail closed (8).** A profile that is missing, malformed, over-schema,
  type-wrong, out of bounds, path-unsafe, or that needs an unbuilt layer is
  refused by the loader or the backend; a helper failure, a failed cgroup
  placement or a corrupt status file never degrades to "run unconfined" or
  "verified". The hardest outcome — *do not run* — wins on any ambiguity.
- **No confinement weakening (1) / no auto-yes (2).** There is no flag that skips
  the backend's confinement or launches an app outside its resolved profile.
  Grants are strictly least-privilege and come only from the validated profile;
  the loader never silently rewrites intent (it refuses a `..` traversal rather
  than normalising it). Turning a device or network off is the default.
- **Profiles are data, not instructions (9/§9).** A profile is validated and
  resolved before any byte of it is used; the shipped ones are `source =
  "official"` (signed), user ones are `"user"`. A profile never carries a real
  user path (added per install instead).
- **Secrets never leak (10).** The gated spawn uses a scrubbed environment, never
  CoreBytes' own, so the box cannot read the operator's API keys from bwrap's
  environment.
- **CLI is the source of truth; GUI is a view (6).** Today the subsystem is
  CLI-driven (`corebytes run --profile`) and there is **no** GUI app-box view
  yet. When one is added it must call the same `appbox` services (loader,
  backend, launcher, registry) — never reimplement confinement — and must show
  the registry's `launched` and `isolation_tested` states distinctly, exactly as
  §5 requires.
