# CoreBytes Analysis Guide

The user how-to: running analyses, reading the panels, editing sandbox
policies. Package internals live in the per-package docs (see
`docs/architecture.md`); this page is only what you type and what you
see.

## Running an analysis

```bash
uv run corebytes                       # interactive: prompts for a path
uv run corebytes /path/to/sample.exe   # direct
uv run corebytes sample.exe -- -v      # args after "--" go to the sample
```

The pipeline (see `docs/cli/pipeline.md`): OS compatibility → OSINT →
static analysis → dynamic sandbox → AI verdict, with a human gate
before any detonation and an analysis cache so a repeat run of the same
file answers instantly.

## Flags

| Flag | Effect |
|---|---|
| `--no-vt` / `--skip-osint` | skip VirusTotal (raises the human gate) |
| `--no-ha` / `--skip-dynamic` | skip Hybrid Analysis submission (raises the human gate) |
| `--no-cache` | ignore cached results, analyse again |
| `--long-ai` / `--verbose-ai` | full analyst report instead of the short verdict |
| `--policy` | open the sandbox-policy editor for this file |
| `--show-policy` | print the resolved policy, nothing runs |
| `--debug` | show the syscall trace stream live while the sandbox runs |
| `--log` | append the sandbox run transcript to the policy's app folder (`run.log`) |
| `--background` / `-b` | detonate in a detached worker (service-style re-run; skips analysis stages) |
| `--ps` | list background instances (optional app name filter) |
| `--check` | report an instance's status, stop reason and tail of its evidence log |
| `--kill` | terminate a background instance (by app name or PID) |
| `--cleanup` | remove folders of finished background instances |
| `--setup` | interactively configure VirusTotal and Hybrid Analysis API keys |

## Reading the panels

- **Static stage**: entropy per section, YARA hits, decoder results
  (math / format / unicorn — `None` means that decoder found nothing),
  extracted IOCs.
- **Sandbox stage**: exit code, runtime, stdout tail, then the
  verdict-evidence block (`Sandbox evidence:` lines). Evidence comes
  from the sandbox kill markers `[sandbox] signal: <reason>` — the
  reasons the strace rows (`LINUX_SANDBOX_SYSCALLS`) and the honeypot
  decoys tripped on. The sample's own printed output is shown but is
  never evidence.
- **Verdict**: malicious / suspicious / clean, each with its reason —
  never a bare number without an explanation.

## Sandbox policies

A policy pins limits and grants for one sample or group of samples.
They all live in the one shared `SANDBOX_CONFIG_FOLDER`
(`~/.corebytes/sandbox`), no matter which OS the policy was written
for:

```bash
uv run corebytes sample.exe --policy        # interactive editor
uv run corebytes sample.exe --show-policy   # print the resolved policy
```

See `docs/sandbox/policy.md` for the format and
`docs/sandbox/sandbox.md` for how a policy becomes a bwrap command.

## The analysis cache

Results are keyed by content hash: same bytes + same code version →
cached panels, no re-run. `--no-cache` forces a fresh analysis. The
cache lives under `~/.corebytes/` (see `docs/core/analysis-cache.md`).

## Tips

- A sample that prints nothing still gets judged: the runtime monitor
  and the exit code carry the verdict, silence alone is not "clean".
- `-2` from the sandbox stage means "no sandbox for this OS" (e.g.
  analysing a Windows binary on a Linux-only build) — honest absence,
  not an error.
- Offline? Everything except VirusTotal / Hybrid Analysis panels works
  without keys or internet.
