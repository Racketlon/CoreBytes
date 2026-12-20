# User settings

A small, **allowlisted** set of tunables you can change without editing source.
Everything here adjusts *detection sensitivity and timeouts* — never confinement.

- **File:** `~/.corebytes/settings.json` (JSON, written atomically,
  `indent=2, sort_keys=True`; env override `CORE_BYTES_SETTINGS_PATH`).
- **Loader:** `config/settings.py` — only keys in its `REGISTRY` are honoured,
  each is range-checked, and an out-of-range or unknown value is **rejected**
  (interactive) or **skipped keeping the default** (at startup). Fail closed.
- **CLI:** `corebytes settings …` (`cli/settings_cli.py`).
- Deep dive: [config/settings.md](../config/settings.md). The split between this
  overridable layer and the edit-the-file `configs.py` is in
  [config/configs.md](../config/configs.md).

> Only the nine keys below can be overridden here. Every other value in
> `configs.py` is edit-the-file tuning, and `constants.py` is fixed ABI — not
> for tuning (CLAUDE.md invariant 7).

---

## The CLI

```bash
corebytes settings                      # list all (same as 'list')
corebytes settings get entropy_threshold
corebytes settings set entropy_threshold 4.5
corebytes settings reset entropy_threshold
corebytes settings reset-all
corebytes settings path                 # prints ~/.corebytes/settings.json

# monitor on/off (see custom-monitors.md)
corebytes settings monitors [--instance <id>]
corebytes settings monitor-enable  <Name> [--instance <id>]
corebytes settings monitor-disable <Name> [--instance <id>]
```

## Every overridable key

Each is a top-level JSON key; the value is a scalar.

| key | overrides (configs) | type | min | max | default | what it does |
|---|---|---|---|---|---|---|
| `entropy_threshold` | `THRESHOLD` | float | 0.0 | 8.0 | 4.0 | "high entropy" cutoff (bits/byte) |
| `pe_section_entropy` | `PE_SECTION_HIGH_ENTROPY_THRESHOLD` | float | 0.0 | 8.0 | 5.0 | PE section high-entropy cutoff |
| `packer_exec_entropy` | `PACKER_EXEC_ENTROPY_THRESHOLD` | float | 0.0 | 8.0 | 7.0 | packed-executable entropy cutoff |
| `ha_timeout_seconds` | `HYBRID_ANALYSIS_MAX_WAIT_TIME` | int | 0 | 3600 | 900 | Hybrid Analysis max wait |
| `ha_check_interval` | `HYBRID_ANALYSIS_CHECK_INTERVAL` | int | 1 | 60 | 5 | Hybrid Analysis poll interval |
| `network_timeout` | `NETWORK_CONNECTIVITY_TIMEOUT` | int | 1 | 30 | 2 | connectivity-probe timeout |
| `helper_timeout` | `HELPER_TIMEOUT_SECONDS` | float | 0.5 | 60.0 | 5.0 | privileged-helper socket timeout |
| `daemon_poll_interval` | `DAEMON_POLL_INTERVAL_SECONDS` | float | 1.0 | 3600.0 | 5.0 | daemon downloads poll interval |
| `report_tail_lines` | `REPORT_TAIL_LINES` | int | 0 | 500 | 20 | monitor-output lines shown in a report |

## Example `settings.json`

```json
{
  "entropy_threshold": 4.5,
  "ha_timeout_seconds": 600,
  "report_tail_lines": 40,
  "monitors": {
    "global": { "SnortMonitor": false },
    "instances": { "detonate_6edb23a4": { "SnortMonitor": true } }
  }
}
```

### The `monitors` section

A separate shape (also validated by `config/settings.py`) that turns runtime
monitors on or off. Monitors are **enabled by default**; one is off only when
explicitly `false`. Resolution order per run: per-instance override → global
override → default-on. (Manage it with the `monitor-enable` / `monitor-disable`
subcommands above rather than hand-editing.)

---

## What is *not* here (edit `configs.py`)

`configs.py` holds the rest of the tunables — grouped and documented in-file:
human-gate length/attempts, the full packer config, Unicorn emulator caps, the
AI prompts, the policy baselines (`POLICY_DETONATE_*`, `POLICY_APP_*`,
`POLICY_BROWSER_*`), the profile limit bounds, Hybrid Analysis URLs/environments,
and the daemon watch folders. Changing those means editing the file (and, for a
packaged install, rebuilding) — they are deliberately *not* exposed as runtime
settings, so the confinement-adjacent ones can't be flipped from a dotfile.
