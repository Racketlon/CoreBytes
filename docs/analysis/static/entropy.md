# Static analysis: entropy

`analysis/static/entropy.py` — the numeric heart of the high-entropy pass.

`Entropy.calculate_shannon_entropy(data: bytes) -> float`

Shannon entropy over the byte histogram — the returned scale is the classic
0.0–8.0 bits per byte:

> **CoreBytes 2.0:** the per-byte loop is the first analyser ported to the
> native engine. `calculate_shannon_entropy` dispatches to
> `corebytes_engine.shannon_entropy` when the engine is built, and falls back to
> the pure-Python `_shannon_entropy_python` otherwise (fail closed, §3.2). The
> two return byte-identical values — enforced by `tests/parity` — and the Rust
> path is ~30–90× faster (`benchmarks/`). The pure-Python method is kept as the
> parity reference and the fallback; it is never routed through the engine.


- ~0.0: uniform padding / zeros;
- ~1.6: repetitive machine text (`mettle -U ...` config strings, tables);
- ~5.0-6.0: compressed or encoded blobs (a real `shikata` stub section);
- 7.9+: encrypted content.

Interpretation is *upstream* selection (`get_high_entropy_sections`) with
two thresholds, both in `config/configs.py`:

| Threshold | Value | Meaning |
|---|---|---|
| `THRESHOLD` | 4.0 | engine pass-1 selection (ELF and PE): "this section gets the full decoder pipeline" |
| `PE_SECTION_HIGH_ENTROPY_THRESHOLD` | 5.0 | the `is_encoded` flag on PE sections |

## The per-section pass and the two gates

Entropy is computed once per section's bytes and then read by two independent
gates: `THRESHOLD` decides which sections pass-1 feeds to the decoder pipeline,
and `PE_SECTION_HIGH_ENTROPY_THRESHOLD` only sets the advisory `is_encoded`
flag. A section below both is not ignored — the executable and plain-data passes
still visit it (see `docs/core/engine.md`).

```mermaid
flowchart TD
  S["each SectionInfo.data"] --> E["calculate_shannon_entropy()"]
  E --> EN{"engine built?"}
  EN -->|yes| R["corebytes_engine.shannon_entropy()"]
  EN -->|no| PY["_shannon_entropy_python() (reference / fallback)"]
  R --> V["entropy 0.0 - 8.0"]
  PY --> V
  V --> T{"entropy > THRESHOLD (4.0)?"}
  T -->|yes| HI["pass-1 selection: full decoder pipeline"]
  T -->|no| LO["left to the executable / plain-data passes"]
  V --> IE{"entropy > 5.0?"}
  IE -->|yes| ENC["SectionInfo.is_encoded = True (advisory hint only)"]
```

A high `is_encoded` flag is a *hint* and never moves a verdict on its own
(invariant 5); it is the observed sandbox behaviour and the trusted scanners
that decide.

What entropy *can't* do — by design decision, not accident: a stageless
payload's C2 config sits at ~1.6 because configuration strings never bother
to hide. That insight is why the engine grew the plain-data pass (pass 3)
that scans low-entropy sections for URL strings — see `docs/core/engine.md`.
Entropy is one detector among many, never the classifier.

`get_pe_section_entropy(file_path)` is a direct convenience wrapper: entropy
per PE section name for quick manual inspection/tests.
