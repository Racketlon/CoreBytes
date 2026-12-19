# CLI: the stage runners

`cli/stages.py` holds the five runners the pipeline calls. One file, one
direction: each runner is a thin, honest wrapper around one engine call plus
its user-facing panel.

| Runner | Backed by | User sees |
|---|---|---|
| `check_os(path)` | `DetectOS.get_os_by_file`, engine's `check_os_file_support` | the OS-compatibility panel |
| `run_osint(path)` | `engine.osint` | the VirusTotal panel |
| `run_static_analysis(path)` | `engine.static_malware_analysis` | one panel per finding |
| `run_dynamic_analysis(path)` | `engine.dynamic_malware_analysis` | the Hybrid Analysis panel |
| `run_ai_assessment(...)` | `context.ai` | the AI overview / "Sandbox stopped" panel |
| `sandbox_stage(...)` | `engine.sandbox` | policy panel + y/n prompt + live output |

## Each runner, and what it calls

```mermaid
flowchart LR
  subgraph stages["cli/stages.py (one engine call each)"]
    CO["check_os(path)"]
    RO["run_osint(path)"]
    RS["run_static_analysis(path)"]
    RD["run_dynamic_analysis(path)"]
    RA["run_ai_assessment(...)"]
    SS["sandbox_stage(path, argv, assume_yes)"]
  end
  CO --> ECO["engine.check_os_file_support"]
  RO --> ERO["engine.osint(path, ai=True)<br/>(VirusTotal)"]
  RS --> ERS["engine.static_malware_analysis(path, ai=True)<br/>display via verdict.display_static_finding"]
  RD --> ERD["engine.dynamic_malware_analysis(path, ai=True)<br/>(Hybrid Analysis)"]
  RA --> EAI["ai.chat → ai.short_verdict →<br/>verdict.apply_required_verdict (scanner sentence wins)"]
  SS --> POL["display.show_policy (resolved policy panel)"]
  SS --> GATE["y/n gate unless assume_yes"]
  SS --> ESB["engine.sandbox(path, argv, trace_consumer)<br/>→ engine.last_sandbox_output"]
```

Each runner is a thin wrapper: it does not decide order (the pipeline
does) and it does not decide the verdict — even `run_ai_assessment` ends by
forcing `apply_required_verdict`, so the model's prose is overwritten with
the scanner sentence (invariant 4).

## Static display layer

`run_static_analysis` renders each engine finding with two rewrites applied
before printing (the engine result itself stays unfiltered for the AI):

- findings whose title matches `OS_ENTRY_TITLES` (the parser's OS line) are
  skipped;
- every finding goes through `verdict.display_static_finding`, which
  collapses noise sections and IP floods — see `docs/cli/verdict.md`.

This split — *engine result honest and complete, display readable* — is why
`.shstrtab` can report 7 real "domains" internally and a single
`suppressed: 7 domains` line on screen without the loss of any evidence.

## `sandbox_stage` and the y/n prompt

`sandbox_stage(path, argv, assume_yes)`:

1. prints the resolved policy panel (`display.show_policy`);
2. unless `assume_yes`, asks `Do you want to run the sandbox (y/n)?`;
3. calls `engine.sandbox(path, argv)` and returns the captured output
   (`engine.last_sandbox_output`) for `_sandbox_report` to inspect.

The question is the interface of Record: the whole detonation only happens
when the user (or `-y`, or a non-blocked cache hit) explicitly authorised it.
