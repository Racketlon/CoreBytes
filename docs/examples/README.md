# Examples & recipes

Copy-paste configuration for the things CoreBytes lets you tune, with every
field named and its allowed values. These are **practical recipes**; the
matching deep-dive doc (linked per section) explains *why* each layer works the
way it does.

CoreBytes runs untrusted binaries, so a convenient edit in the wrong file is a
security bug, not a tweak. Two rules run through every example here:

- **Fail closed.** A config the loader cannot fully trust (an unknown key, an
  out-of-range value, a policy without its `.trusted` marker) is rejected or
  clamped to the hardest setting — never quietly accepted.
- **Static suspicion is a hint, never proof.** None of these knobs let a finding
  "decide". `cli/verdict.py` owns the verdict; the human makes the final call.

---

## Two TOML systems that are easy to confuse

They both use TOML and both describe "a sandbox", but they are **different
systems with different schemas, folders and vocabularies**. Keep them apart:

| | Detonation **policy** | App-box **profile** |
|---|---|---|
| Purpose | confine an *untrusted sample* during analysis | box an *everyday app* you use (Spotify, Chrome…) |
| Folder | `~/.corebytes/sandbox/<stem>.toml` | `~/.corebytes/profiles/<os>/<name>.toml` |
| Network values | `none` / `host` | `on` / `off` / `allowlist` |
| Trust model | companion file is clamped to `detonate` unless a `.trusted` marker matches its hash | profile is untrusted data: validated, never trusted to relax confinement |
| Recipe | [detonation-policies.md](detonation-policies.md) | [app-box-profiles.md](app-box-profiles.md) |

---

## What you can configure

| Recipe | Lives in | CLI | Deep dive |
|---|---|---|---|
| [App-box profiles](app-box-profiles.md) | `~/.corebytes/profiles/<os>/` + shipped `profiles/<os>/` | `corebytes run --profile <name>` | [appbox/app-boxes.md](../appbox/app-boxes.md) |
| [Detonation policies](detonation-policies.md) | `~/.corebytes/sandbox/` | `corebytes --policy <target>` | [sandbox/policy.md](../sandbox/policy.md) |
| [User settings](settings.md) | `~/.corebytes/settings.json` | `corebytes settings …` | [config/settings.md](../config/settings.md) |
| [Custom monitors](custom-monitors.md) | `~/.corebytes/monitors/<Name>/` | `corebytes settings monitors` | [monitoring/plugins.md](../monitoring/plugins.md) |
| [Daemon & jobs](daemon-and-jobs.md) | `~/.corebytes/daemon/` + systemd | `corebytes daemon` | [daemon/daemon.md](../daemon/daemon.md) |

Everything else is either **fixed ABI** (`config/constants.py`, not for tuning)
or **edit-the-file** tuning in `config/configs.py`; only the nine keys in
[settings.md](settings.md) are overridable without touching source. See
[config/configs.md](../config/configs.md) for the constants-vs-configs split.

> Paths assume the defaults. Each location honours an env override
> (`CORE_BYTES_PROFILES_DIR`, `CORE_BYTES_SETTINGS_PATH`,
> `CORE_BYTES_MONITORS_DIR`, …) — handy for a test harness, never required.
