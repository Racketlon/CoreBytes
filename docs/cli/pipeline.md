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

## What the pipeline deliberately does not do

- it never converts static suspicion into a block;
- it never lets the model phrase the verdict (see `docs/cli/verdict.md`);
- it never re-analyses on a cache hit (`--no-cache` opts out; a fresh
  favourable scan still cannot lift an earlier behaviour stop).
