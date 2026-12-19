# Config: the user settings override layer

`config/settings.py` — a curated, **fail-closed** override layer over
`configs.py`, persisted to `~/.corebytes/settings.json` and editable from both
`corebytes settings` (CLI) and the GUI Settings tab. CLAUDE.md invariant 7 splits
config in two: `constants.py` is fixed ABI (kernel/seccomp values, OS paths) and
`configs.py` is the single *tunable* file. This module sits one layer above
`configs.py`: it lets a user change a **small allowlist** of those tunables —
detection thresholds and timeouts — and nothing else. A settings file can shift
detection sensitivity; it can never reach a confinement knob. For the full
catalogue of what `configs.py` holds, see [configs.md](configs.md); this page
covers only the override mechanism.

---

## Precedence — defaults, then overrides, then flags

```mermaid
flowchart LR
  A["configs.py<br/>shipped defaults (invariant 7)"] --> M["effective value"]
  B["~/.corebytes/settings.json<br/>user overrides (allowlist only)"] -->|"apply_user_overrides()<br/>at configs import"| M
  C["corebytes settings set &lt;id&gt; &lt;value&gt;<br/>/ GUI Settings tab"] -->|"writes the JSON,<br/>validated first"| B
  M --> U["analysers read the configs global"]
```

- `apply_user_overrides(namespace)` runs **once**, at the end of `configs.py`
  import, before any consumer binds a tunable. For each allowlist entry the user
  overrode with a *valid* value, it rebinds `configs.<CONFIG_KEY>` to it; the
  analysers then read the overridden global with no knowledge that a user touched
  it.
- The CLI (`cli/settings_cli.py`) and GUI tab (`gui/tabs/settings.py`) are two
  front doors onto the one `settings.json` store (invariant 6) — neither reaches
  further than `config.settings`, so neither can reach a confinement value.

---

## The allowlist gate — only curated keys, fail closed

The override surface is a fixed `REGISTRY` of `SettingSpec` rows. Each row names
exactly one `configs.py` global it may change, with a type and bounds. A key not
in the registry is simply **not changeable** — there is no generic "set any
config value" path.

```mermaid
flowchart TD
  R["requested: set &lt;id&gt; = &lt;value&gt;"] --> A{"id in REGISTRY?"}
  A -->|no| X["SettingsError 'unknown setting'<br/>— refused, nothing written"]
  A -->|yes| B{"value coerces to the spec's<br/>type AND within [min, max]?"}
  B -->|no| Y["SettingsError 'out of bounds' / 'not a valid int'<br/>— refused, never clamped silently"]
  B -->|yes| W["persist to settings.json<br/>(atomic write)"]
```

Why this is safe to expose:

- **Allowlist only.** `REGISTRY` deliberately lists *only* detection-sensitivity
  and timeout/perf knobs — the entropy cut-offs, the Hybrid Analysis
  timeout/interval, the connectivity-probe timeout, the helper/daemon timeouts,
  the report tail length. It excludes **every** confinement knob — the human
  gate, the seccomp lists, policy resolution, sandbox paths — so no setting can
  weaken containment (invariant 1).
- **Bounded, never clamped.** `SettingSpec.coerce()` range- and type-checks every
  value against the spec. An out-of-range or wrong-typed value is *rejected* with
  a `SettingsError` the user sees, never silently clamped into a different state.
  (A numeric spec even rejects a bool, since a bool is an int in Python.)
- **User config, never a sample.** Settings are read from the user's own file at
  startup, never from an analysed file (invariant 3). Applying them is a plain
  value substitution; it changes detection sensitivity and timeouts, never what
  the sandbox allows.
- **Fail closed.** A missing, unreadable or corrupt `settings.json`, an unknown
  key, or any single invalid entry falls back to the shipped default (invariant
  8). `apply_user_overrides()` **never raises** — a bug here must not break config
  loading, so the worst case is "defaults stand".

Current allowlist (see `REGISTRY` for the authoritative list): `entropy_threshold`,
`pe_section_entropy`, `packer_exec_entropy`, `ha_timeout_seconds`,
`ha_check_interval`, `network_timeout`, `helper_timeout`, `daemon_poll_interval`,
`report_tail_lines`. Adding a row is a deliberate decision to let users change
that one `configs.py` value; omitting one keeps it fixed.

---

## The `corebytes settings` subcommand

`cli/settings_cli.py` is the CLI view. It is kept dependency-light (plain stdout)
so the thin entry dispatcher can reach it without pulling in the analysis stack.

```bash
corebytes settings                      # == list: every setting, grouped, value + default
corebytes settings list
corebytes settings get <id>
corebytes settings set <id> <value>     # validated against the spec; refused if out of bounds
corebytes settings reset <id>           # restore one shipped default
corebytes settings reset-all            # clear every known override
corebytes settings path                 # print the settings file location
```

An entry marked `*` in the listing has been changed from its shipped default.
`set` prints the stored value on success and a `SettingsError` message (exit 1)
when the id is unknown or the value is out of bounds — the gate above, surfaced
to the user.

The same file also carries the runtime-monitor on/off map under its `monitors`
key (global and per-instance), edited with `corebytes settings monitors` /
`monitor-enable` / `monitor-disable`. That selection lowers detection
sensitivity, never confinement; see [monitoring plugins](../monitoring/plugins.md).

---

## GUI parity

The GUI **Settings tab** (`gui/tabs/settings.py`) is the other view onto the same
`~/.corebytes/settings.json` and `~/.corebytes/monitors/`. It renders the same
`REGISTRY` tunables as spin boxes and the same monitor list as a checkable list,
and writes back through the identical `settings.set_value()` / `set_monitor()`
calls — so a change made in either front door is the same validated, allowlisted,
fail-closed write (invariant 6). Neither view can reach a confinement knob,
because both go through `config.settings`.

**Related docs:** [configs (the tunable catalogue)](configs.md) ·
[monitoring plugins (monitor selection)](../monitoring/plugins.md)
