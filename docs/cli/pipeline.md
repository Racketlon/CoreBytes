# CLI: the pipeline orchestrator

`cli/pipeline.py` owns **which** stages run, **in which order** and **what
is remembered**. Each runner itself lives in `cli/stages.py`.

```
main(args)
 └─ run_pipeline(args, path)
     ├─[0] cache lookup              hash_file → AnalysisCache.get(digest, wanted)
     │      hit → show_cache_hit panel
     │      blocked → "Blocked: ... not executed." (stop, nothing runs)
     │      hit && not blocked → straight to [5] (assume_yes)
     ├─[1] run_osint                 VirusTotal by MD5       (--no-vt skips)
     │      VT hit → AI short verdict + cache.put(blocked=True) → STOP
     ├─[2] run_static_analysis       Engine 3-pass scan      (always)
     ├─[3] run_dynamic_analysis      Hybrid Analysis cloud   (--no-ha skips)
     ├─[4] AI overview               brief_for_short + required_verdict → AI.chat
     │                               model prose forced under required verdict
     ├─[5] sandbox_stage             policy panel + "Do you want to run... (y/n)?"
     │                               (-y / cache-hit skips the question)
     └─[6] _sandbox_report           sandbox_evidence(output) → findings list
             stopped? → second AI call "Sandbox stopped this file"
             cache.put(..., blocked=bool(findings))
```

```mermaid
flowchart TD
  M["run_pipeline(args, path, can_detonate)"] --> H["hash_file → digest, size"]
  H --> BLK{"cache entry<br/>blocked == True?"}
  BLK -->|yes| STOP1["show hit + 'Blocked: not executed'<br/>(--no-cache cannot bypass a block)"]
  BLK -->|no| BG{"--background?"}
  BG -->|"yes & can_detonate"| BGR["sandbox_stage(background=True)<br/>skip all analysis; nothing cached"]
  BG -->|no| HIT{"cache hit & not --no-cache?"}
  HIT -->|yes| HITR["show hit → sandbox_stage →<br/>_sandbox_report; merge-block if stopped"]
  HIT -->|no| OS["[1] run_osint (VirusTotal)<br/>--no-vt → 'Skipped'"]
  OS --> VT{"osint_statement:<br/>flagged bucket?"}
  VT -->|yes| VTSTOP["AI short verdict + cache.put(blocked=True,<br/>stages=['osint']) → STOP"]
  VT -->|no| ST["[2] run_static_analysis (always)"]
  ST --> DY["[3] run_dynamic_analysis<br/>--no-ha → skip"]
  DY --> AI["[4] required_verdict + brief_for_short<br/>→ AI Overview (prose under the verdict)"]
  AI --> CD{"can_detonate?"}
  CD -->|no| NODET["static-only: no detonation,<br/>verdict rests on reputation + static"]
  CD -->|yes| SB["[5] sandbox_stage:<br/>policy panel + y/n gate (unless -y / hit)"]
  SB --> SR["[6] _sandbox_report"]
  NODET --> SR
  SR --> EV["sandbox_evidence(output) → findings"]
  EV --> F2{"findings?"}
  F2 -->|yes| REC["recompute required_verdict(+findings)<br/>+ 2nd AI 'Sandbox stopped this file'"]
  F2 -->|no| INC{"sandbox_inconclusive?<br/>(trusted marker)"}
  INC -->|yes| INCR["'Analysis inconclusive' note<br/>(trusted reason, fail closed) → NO cache.put"]
  INC -->|no| KEEP["keep the overview (fallback_ai)"]
  REC --> PUT["cache.put(blocked=bool(findings))"]
  KEEP --> PUT
```

## The two sequence guarantees

1. **The AI overview exists so the user can decide before anything runs.**
   Stage [4] prepares the decision; stage [5] executes it. Information
   precedes detonation, always.
2. **The cache can only proceed or refuse — never soften.** A cache hit skips
   the scanners and detonates directly (`assume_yes=True`); a blocked entry
   refuses outright. No path exists where stored data *downgrades* a verdict:
   only behaviour and reputation flag, never one static scanner guess.

## Fact collection

Every stage appends a formatted string to `collected_data`
(`cli/context.py`): `Static Malware Analysis: <result>`,
`Dynamic Malware Analysis: <result>`, `Sandbox behaviour: <findings>`.
Long mode (`--short-ai` off, i.e. `--long-ai`) sends this raw accumulation to
the model; short mode replaces it with the compact `brief_for_short`.

## `_sandbox_report` — behaviour beats everything

After the (monitored) detonation:

1. `sandbox_evidence(sandbox_output, sandbox_stop_reason)` reduces the raw output to findings, prioritizing the trusted stop reason provided by the engine;
2. findings exist → recompute `required_verdict(..., sandbox_findings)` and
   call the AI a second time (`"Sandbox stopped this file"`, no disclaimer —
   the sandbox decided, the model only narrates);
3. `AnalysisCache.put(...)` stores digest-keyed record with
   `blocked = bool(sandbox_findings)` — the run the monitor stopped is
   marked, and identical bytes never execute again.

A run whose monitor caught nothing stores `fallback_ai` (the overview) and
`blocked=False`.

### Inconclusive runs fail closed (never "clean")

A detonation that could not be **observed to completion** — the sandbox box
never started (e.g. a Windows run launched without administrator rights, so
Sandboxie was never configured), the tracer was lost, or the sample outran the
policy timeout — must never clear a file: an un-observed run has seen no
behaviour. The backends mark such a run by appending the trusted
`inconclusive_marker()` line (`sandbox/result.py`,
`[sandbox] signal: verdict is inconclusive (<reason>)`), read only from the
backend's own marker, never from a sample-printed line. When there are no
behaviour findings, `_sandbox_report` consults `sandbox_inconclusive(output)`:
if set, it **overrides** the pre-detonation overview with a yellow
"Analysis inconclusive" note carrying the trusted reason (on Windows this
surfaces the "relaunch as administrator" guidance), phrased by the pipeline and
never the model (invariant 4), and it **does not cache** the run — so a rerun
truly re-detonates instead of being served a stale "clean" answer. This keeps
the CLI in step with the GUI, which already fails closed on the same marker.

## What the pipeline deliberately does not do

- it never converts static suspicion into a block;
- it never lets the model phrase the verdict (see `docs/cli/verdict.md`);
- it never re-analyses on a cache hit (`--no-cache` opts out; a fresh
  favourable scan still cannot lift an earlier behaviour stop).
