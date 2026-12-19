# Parity harness

Python-vs-Rust equivalence checks for the CoreBytes 2.0 refactor. The migration
rule (CLAUDE.md §3.2): **a Python analyser is replaced only after its Rust port
returns the same facts on this corpus.** These tests encode that gate.

- `corpus.py` — a small, deterministic set of **synthetic and benign** byte
  blobs (and files built from them), shared with `benchmarks/`. Generated from
  fixed seeds so Python and Rust see byte-for-byte identical input. No real
  malware or captured samples ever live here (lab rules, CLAUDE.md §8).
- `test_*_parity.py` — one module per analyser. Each **skips** while the Rust
  port does not exist yet (the engine lacks the expected export), so the file is
  green on the current tree, and becomes a hard failure on any drift the moment
  the port lands.

Run it (refactor branch):

```
uv run pytest tests/parity -q
```

The first target is `shannon_entropy` (see `test_entropy_parity.py`); when it is
ported, expose it on `corebytes_engine` under that name and the parity cases
activate automatically.
