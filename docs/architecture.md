# Architecture

How CoreBytes is put together: package map, layer ownership and the data
structures that cross module boundaries.

| Overview doc | Where |
|---|---|
| user how-to | `docs/CoreBytes-Analysis-Guide.md` |
| environment setup | `docs/Prerequisites.md` |
| full orchestration walkthrough with a designed sample | `docs/workflows/workflows-and-pipelines.md` |
| deepest dive, RAW data per stage | `docs/workflows/full-trip-service-sync.md` |
| deepest dive, the Windows box (Sandboxie/Sysmon) | `docs/workflows/full-trip-windows.md` |
| tools/projects this is built on | `docs/references.md` |

---

## Package map

```
corebytes/
├── ai/                local Ollama verdict writer (never the decider)
├── analysis/
│   ├── static/        offline scanner: OS detect, ELF/PE parsers, entropy,
│   │                  YARA, decoder pipeline, IoC extraction, document
│   │                  inspection (PDF/OOXML/OLE/RTF — hints only)
│   └── dynamic/       Hybrid Analysis (Falcon Sandbox) cloud client
├── cli/               entry point, pipeline orchestration, verdict rules
├── config/            central tuning (configs.py) + fixed ABI (constants.py)
├── core/              the Engine and the analysis cache
├── gui/               PySide6 shell (optional extra, not wired yet)
├── osint/             VirusTotal client
├── monitoring/        runtime detector package (Monitor contract,
│                      per-OS syscall trace tables via
│                      syscall_signals_for_platform)
├── sandbox/           the offline detonation stack, dispatched to the
│                      platform folder matching DetectOS (linux/, and
│                      windows/ as a contributor drop-in)
├── security/          the human gate
└── utils/             hashing, JSON formatting, network probe
```

Two folders are intentional placeholders: `corebytes/monitoring/`
(the runtime-monitor package for the required stream/export wiring on
pairing platforms — the Linux package itself is live) and
`corebytes/sandbox/windows/`
(Windows work — `SandboxHandler` answers exit code `-2` for it).

## Three orchestrators, one per layer

| Orchestrator | Module | Owns |
|---|---|---|
| pipeline orchestrator | `cli/pipeline.py` | which stages run, in which order, what is remembered |
| engine orchestrator | `core/engine.py` | which analysers a stage executes and their result shape |
| sandbox orchestrator | `sandbox/handler.py` → explicit platform branch → `linux/sandbox.py` | the side-effectful part: the confined detonation |

The rule all three share: **only observed behaviour or network reputation
decides "malicious" — static suspicion never blocks by itself.** The model
(`ai/ai.py`) never owns the decision either; `cli/verdict.py` computes the
required sentence and forces it onto the model's prose.

## Crossing data structures

| Structure | Where you meet it | Note |
|---|---|---|
| `IOCResult(...)` | static panels | nine indicator lists of one decoded version: `ips, urls, domains, ports, socket_structures, dlls, apis, file_paths, commands` |
| `SectionInfo` | `elf_analyzer` / `pefile_analyzer` | name, data, size, entropy, virtual address, raw offset, executable flag |
| `Policy` | `sandbox/linux/policy.py` | the single source of truth for the detonation layers |
| `SandboxResult` | `linux/sandbox.py` | exit code, `timed_out`, `stopped`, duration, backend, limits, seccomp, output |
| cache entry | `~/.corebytes/analysis-cache.json` | digest → stages covered, condensed facts, `blocked` flag |
