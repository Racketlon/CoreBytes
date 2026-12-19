# Static analysis: YARA

`analysis/static/yara_analyzer.py` — the signature engine of the scanner.
Conventions carried over from the PoC: **{ string = ... ; } all pattern
blocks** and the scan strategy of multi-target hunting in **sample files
that are as close to the target as possible**.

> **CoreBytes 2.0:** YARA matching is ported to the native engine.
> `corebytes_engine.YaraScanner` (built on the `yara-x` crate, pure Rust)
> compiles one namespace per discovered rule file — same fail-closed-per-rule
> behaviour — and `scan()` dispatches to it, falling back to yara-python (the
> parity reference) otherwise. All 1054 vendored rules compile under YARA-X
> unchanged. The two paths return the same matched rules and matched pattern
> identifiers (`$a`, …) on the parity corpus — synthetic rules spanning
> string/hex/regex/nocase/`uint16`+wildcards, and the real packs scanned against
> benign/synthetic files (`tests/parity`). The engine only *reports* matches:
> the `__yara_verdict__` marker and the threat level are still decided in Python
> (invariants 5, 9).

## Scan flow → trusted marker

YARA is **one of the two static scanners that may move a verdict alone** (the
other is the document execution-indicator, see
[`document-analyzer.md`](document-analyzer.md)); everything else static is a
hint. The engine never reads maliciousness from the free-text section strings a
sample can shape — it reads the structured `__yara_verdict__` marker it attaches
itself.

```mermaid
flowchart TD
  F["file bytes"] --> SC["YaraAnalyzer.scan()"]
  SC --> EN{"engine built?"}
  EN -->|yes| RX["corebytes_engine.YaraScanner (YARA-X)"]
  EN -->|no| YP["yara-python (reference / fallback)"]
  RX -->|engine error| YP
  RX --> M["matched rule → matched patterns"]
  YP --> M
  M --> A["analyze(): is_malicious = len(matches) > 0<br/>threat_level from match count"]
  A --> MK["engine attaches __yara_verdict__<br/>(trusted dict: is_malicious, threat_level, matched_rules)"]
  MK --> VD["cli/verdict.py reads the marker — a decision"]
```

## Rule base: auto-discovered, namespaced

There is no hard-coded rule list. `YaraAnalyzer` recursively discovers every
`.yar`/`.yara` file under its rules directory (`rglob`), compiling each into its
own namespace so two packs that define a rule of the same name
(`vendor/a/apt.yar` and `vendor/b/apt.yar`) do not collide. The shipped base is
the vendored set (~1054 rules — signature-base, ReversingLabs and others) under
`analysis/static/yara/vendor/`; adding a rule is dropping a `.yar` file there.
Compilation is fail-closed *per file*: a file that does not compile is skipped
with a log line and the rest still load (so one bad vendor update never blinds
the scanner).

## The API

| Method | Returns | Role |
|---|---|---|
| `scan(path)` | `dict[str, list[str]]` — matched rule → its matched pattern ids (`$a`, …) | the engine path (`corebytes_engine.YaraScanner`, YARA-X) |
| `_scan_python(path)` | same shape | the yara-python parity reference / fallback |
| `get_matched_rules(path)` | `list[str]` | just the matched rule names |
| `analyze(path)` | the verdict dict (below) | what the engine attaches as `__yara_verdict__` |

`analyze()` shapes the trusted marker. Maliciousness is decided from the **count
of matched rules**, never from any per-rule `meta` a vendor rule could carry:

| Field | Value |
|---|---|
| `threat_level` | `HIGH` if matches `≥ YARA_THREAT_HIGH_MATCHES`, `SUSPICIOUS` if `≥ YARA_THREAT_SUSPICIOUS_MATCHES`, else `CLEAN` |
| `is_malicious` | `len(matches) > 0` |
| `matched_rules` | the matched rule names |
| `matched_patterns` | rule → matched pattern ids |
| `total_matches` | number of matched patterns |

Both thresholds live in `configs.py` (tunable, invariant 7). The rule is
deliberately simple and high-precision: a benign file essentially never trips a
curated malware rule, so even a single match is treated as malicious — this is
what makes YARA a *trusted* static scanner rather than a hint.

## Integration

`is_malicious` in the `__yara_verdict__` marker is one of the flippers of
`required_verdict` (see [`../../cli/verdict.md`](../../cli/verdict.md)), which makes
YARA one of only two static stages that can push the verdict on their own.
Everything else static (IoC hits, entropy) is evidence only — the YARA marker is
evidence *and* a decision, read from the structured marker, never from the
section free text (invariants 5, 9).
