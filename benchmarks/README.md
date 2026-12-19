# Benchmarks

Timing harness for the merge gate (CLAUDE.md §7): the refactor branch merges
only when the static stage is **measurably faster** on this set and **nothing
measured is slower**.

- `bench_static.py` — times each registered static analyser over the shared
  parity corpus (`tests/parity/corpus.py`) and writes JSON. Today it times the
  Python reference analysers; that is the baseline a Rust run is compared
  against. Each ported analyser adds a second entry (e.g. `entropy` vs
  `entropy_rust`) so the two are timed on identical input.

Run it:

```
uv run python benchmarks/bench_static.py --iterations 2000
```

Output goes to `benchmarks/results/` (git-ignored — timings are machine
specific). To compare branches, run on each with the same `--iterations` on the
same machine and diff the `results/latest.json` files; commit the *conclusion*
(a note in the PR), not the raw timing files.
