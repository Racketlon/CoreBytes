# CLI: entry, arguments and file resolution

## `cli/entry.py` — the executable mode dispatch

CoreBytes 2.0 is **one executable with several modes**. `cli/entry.py` is
what the `corebytes` console script and the frozen binary resolve to; it is
deliberately thin and peeks at `sys.argv` *before* importing anything heavy,
so the privileged `helper` path never drags in the GUI, pipeline or sandbox
stack (invariant 11), and each mode's module is imported lazily inside its
own branch.

```mermaid
flowchart TD
  E["entry.main()"] --> W{"os.environ[WORKER_ENV] == '1'?"}
  W -->|yes| WK["sandbox.background.run_worker(argv)<br/>stdio untouched (raw trace bytes)<br/>— wins before any mode parsing"]
  W -->|no| U["_force_utf8_stdio() (Windows only)"]
  U --> M{"first arg in _MODES?<br/>{gui, daemon, helper, run, settings}"}
  M -->|gui| G["_run_gui → gui.main.main_app<br/>(ImportError → exit 2, 'install gui extra')"]
  M -->|daemon| D["_run_daemon → daemon.run<br/>static-only triage, no detonate, no network"]
  M -->|helper| H["_run_helper → refuse, exit 2<br/>(root-only binary; fail-closed stub, inv. 11)"]
  M -->|run| R["_run_app_box → appbox.launcher.run_cli<br/>'run --profile NAME' launches an app box"]
  M -->|settings| S["_run_settings → cli.settings_cli.run_cli<br/>allowlisted tunables only"]
  M -->|"no mode keyword<br/>(path / flag / nothing)"| C["cli.main.main()<br/>the classic analysis CLI (below)"]
```

Order is load-bearing: the worker re-exec (carried in `WORKER_ENV`, not a
keyword) wins first; an unimplemented/refused mode exits non-zero
(`_EXIT_UNIMPLEMENTED = 2`) so a script can never read "refused" as success
(invariant 8). `--background` / `-b` is **not** a mode here — it is a flag
of the default analysis CLI that detaches the detonation as a worker (see
`cli/arguments.py` and `run_pipeline`'s background fast path).

## `cli/main.py` — the entry point

`main()` is deliberately thin; it routes and nothing else:

1. `parse_args`
2. human gate — **only when `--no-vt` or `--no-ha` is given**: those flags
   switch off the network-facing security stages, and a run that could be
   embedded in a script must not be trivially automatable
   (`cli/access.py` → `security/human_gate.py`, exit code 2 on failure);
3. banner (`display.welcome`)
4. `get_file_path` / `locate_file`
5. `follow_launcher`
6. OS-support check — reports host/target compatibility and returns whether the
   host can natively **detonate** the file. It never aborts: a document or a
   binary built for the other OS is still analysed statically (and via OSINT /
   the cloud sandbox), only not detonated here. The result is passed to the
   pipeline as `can_detonate`, which skips the sandbox stage when it is False.
7. mode switch: `--policy` → interactive editor, `--show-policy` → print
   resolved policy, otherwise → `run_pipeline(args, path, can_detonate)`.

`--version` / `-v` is handled right after `parse_args`: it prints the single
`corebytes.version.__version__` (resolved from the installed metadata, with a
`pyproject.toml` fallback) and exits, so the banner and the flag never drift.

`--engine-info` is handled next, the same way: it asks
`analysis/rust_engine.load_engine()` whether the bundled native engine
(`corebytes_engine`, CoreBytes 2.0) loads and passes its schema gate, prints
`present (version …, schema …)` or a `not available` line, and exits. It is a
diagnostic only — it never runs analysis and never changes a verdict.

After the handover `main()` never touches the file again.

## `cli/arguments.py`

| Flag | Effect |
|---|---|
| `file` (positional, optional) | the binary; bare names are resolved via `PATH` |
| `--version` / `-v` | print the CoreBytes version and exit |
| `--engine-info` | print whether the native Rust engine is available, then exit |
| `--no-vt` / `--skip-osint` | skip VirusTotal (raises the human gate) |
| `--no-ha` / `--skip-dynamic` | skip Hybrid Analysis (raises the human gate) |
| `--no-cache` | ignore cached results, analyse again |
| `--long-ai` / `--verbose-ai` | full analyst report instead of the short verdict |
| `--policy` | open the companion-policy editor for the file (writes the `.trusted` marker) |
| `--profiles` | list built-in and custom reusable profiles |
| `--profile NAME` | create or edit a reusable profile (no `.trusted` marker) |
| `--policies` | list per-app companion policies (TOML + `.trusted`) |
| `--delete-profile NAME` | delete a custom reusable profile |
| `--delete-policy NAME` | delete a companion policy and its trusted marker |
| `--cached` | list the shared analysis cache (file, SHA-256, size, stages, blocked) |
| `--show-policy` | print the resolved policy, nothing runs |
| `--debug` | show the syscall trace stream live while the sandbox runs |
| `--log` | append the sandbox run transcript to the policy's app folder (`run.log`) |
| `--background` / `-b` | detach the detonation as its own worker (service-style re-run) |
| `--ps` | list background instances (optional app name filter) |
| `--check` | report an instance's status, stop reason and tail of its evidence log |
| `--kill` | terminate a background instance (by app name or PID) |
| `--cleanup` | remove folders of finished background instances |
| `--setup` | interactively configure VirusTotal and Hybrid Analysis API keys |
| `sample_args…` | everything after the flags is passed to the sample inside the sandbox |

Boolean CoreBytes flags work **before or after** the file path: `parse_args`
lifts them out of the `argparse.REMAINDER` tail first (`_lift_corebytes_flags`),
so `corebytes sample.elf --no-cache` takes effect instead of being swallowed
into the sample's arguments. Anything after an explicit `--` separator is the
sample's, verbatim; `sample_arguments()` returns the post-`--` tail unchanged
and otherwise drops any stray CoreBytes-owned flag (`CLI_FLAGS`), so
`corebytes file -- --verbose` hands only `--verbose` to the sample.

## `cli/launcher.py`

- `locate_file(raw)`: expands `~`, falls back to `shutil.which` for bare
  names;
- `follow_launcher(path)`: wrappers count — a shebang script whose last
  `exec` names the real program is followed (max 6 hops, cycle-guarded,
  statically resolvable tokens only; `-c` and `$`/`=` invocations are
  rejected). This is how a `.sh` dropper running `exec ./real_payload`
  still triggers the OS-support check against the **payload**, not the
  wrapper.

## `cli/context.py`, `cli/display.py`, `cli/access.py`

- `context.py`: the shared singletons (`console`, `ai`, `engine`) plus
  `collected_data`, the accumulating fact list AI runs read;
- `display.py`: banner, error boxes, the `--show-policy` panel;
- `access.py`: CLI wrapper of the human gate → red "Access denied" panel +
  `sys.exit(2)`.
- `cache_list.py`: `--cached` table reader over `core.analysis_cache.AnalysisCache`
  (no GUI import, so it works in the CLI bundle).
- `profiles.py`: list/edit/delete commands for profiles and companion policies.

## Shared profile helpers

`sandbox/profiles.py` is the GUI-free home of the profile/policy helpers
(`builtin_profiles`, `custom_profiles`, `app_policies`, `list_profiles`,
`policy_by_name`, `build_profile`, `save_profile`, `rename_profile`,
`delete_profile`, `delete_app_policy`, `validate_profile_name`). It has no
`corebytes.gui` import so the frozen CLI can use it; the GUI re-exports
thin wrappers that pass its injectable `SANDBOX_CONFIG_FOLDER`. A companion
policy is identified by a `.trusted` marker next to its TOML — the friendly
`name` field (`Firefox`) may differ from the app-key file stem
(`firefox-esr`), which is what resolves the policy at run time.
