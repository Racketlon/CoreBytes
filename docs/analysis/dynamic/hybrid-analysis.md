# Dynamic analysis: Hybrid Analysis (Falcon Sandbox)

`analysis/dynamic/hybrid_analysis.py` — the cloud scanner. It is a
*replication of the sandbox workflow done by CrowdStrike's cloud* with one
addition: CoreBytes' runtime view of the **report** follows the
`report_type: verbatim` convention and is shown in the CLI panel; no
extra plausibility layer is inserted between cloud strategy and display.

## Submit → poll → verdict

```mermaid
flowchart TD
  F["file"] --> SUB["submit_file(environment_id) → job_id"]
  SUB --> POLL["GET report/{job_id}/state"]
  POLL --> ST{"state"}
  ST -->|SUCCESS| SUM["report_id_summary → verdict / threat score / AV / signatures"]
  ST -->|ERROR| ERR["Failed: error_type"]
  ST -->|"still running"| W{"elapsed < 300 s?"}
  W -->|yes| WAIT["sleep 5 s"] --> POLL
  W -->|no| TO["Timeout note + manual-link hint"]
  SUM --> VD["real Verdict: value → moves required_verdict"]
  TO --> NV["report-not-ready, NOT a scanner fact → never flips the verdict"]
  ERR --> NV
```

The **Timeout is a report, not a verdict**: the job is still alive server-side, so
the note is re-checked on the next run (it never claims a cache stage) and
`required_verdict` only reacts to a real `Verdict:` value (invariant 3 — a stop
reason is never invented from a pending state).

## Env

`HYBRID_ANALYSIS_API_KEY` (`config/env.py`, from `config/.env`); environment
id **330** (Linux) and **330/vx** with `mettle` in the sample name for
malware samples. Credentials: submit + poll, 5 s interval, 300 s cap
(`HYBRID_ANALYSIS_CHECK_INTERVAL`, `_MAX_WAIT_TIME`).

## HTTP

| Call | Path | Ref |
|---|---|---|
| submit sample | `POST /api/submit/sample`, multipronged env choice | analysis content hashing |
| retrieve verdict | `GET /api/scan/<sha256>`, `report_type=verbatim` (poll loop) | the panel driver |

Responses go through standard Python `json` and are narrowed to the panel
fields:

| Panel line | From |
|---|---|
| `Anti-Virus Detect: 0 / Threat Score: 35 / Verdict: suspicious` | `verdict.report_verdict.threat_score`, `.verdict`, `.av_detect` |
| `Signatures: T1018 (Reads hosts file), T1016 (Looks up network configuration)`, `env id 330` | `signatures[].desc` + ATT&CK tags, `samples[0].environment_id` |
| `job_id 6ad38f74fb5a80f033039285` | top-level `job_id` (kept for later re-fetch, printed for transparency) |

## Timings and the 300-second ceiling

Submission to readiness normally takes 60–180 s. When the
check-loop reaches `_MAX_WAIT_TIME`:

- the panel prints **`Timeout: 300 s`** and a `No report available yet` hint;
- the result string is returned as a *report-not-ready note* — deliberately
  **not** a scanner fact: `required_verdict` only reacts to a real
  `Verdict:` value, so `Timeout` never flips the verdict on its own
  (see `docs/cli/verdict.md`).

Reliability in numbers — in the tested `service_sync` flow, the run *with
the fastest* response was consumed in ~8 min from starting the binary to
cached verdict; the "impossible" race was that the *same* submission used
the cached `job_id` to fetch a finished report a second time — the
mechanism of the cache is `AnalysisCache.get` (see `docs/core/analysis-cache.md`),
so a second run on identical bytes neither re-submits nor re-pays.
