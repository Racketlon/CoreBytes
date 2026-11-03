# CLI: entry, arguments and file resolution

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
6. OS-support check
7. mode switch: `--policy` → interactive editor, `--show-policy` → print
   resolved policy, otherwise → `run_pipeline(args, path)`.

After the handover `main()` never touches the file again.

## `cli/arguments.py`

| Flag | Effect |
|---|---|
| `file` (positional, optional) | the binary; bare names are resolved via `PATH` |
| `--no-vt` / `--skip-osint` | skip VirusTotal (raises the human gate) |
| `--no-ha` / `--skip-dynamic` | skip Hybrid Analysis (raises the human gate) |
| `--no-cache` | ignore cached results, analyse again |
| `--long-ai` / `--verbose-ai` | full analyst report instead of the short verdict |
| `--policy` | open the sandbox-policy editor for the file |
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

`sample_arguments()` drops CoreBytes-owned flags (`CLI_FLAGS`) and a leading
`--` from the tail, so `corebytes file -- --verbose` hands only `--verbose`
to the sample.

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
