# Testing

## Layout

```
tests/
├── core/         engine tests (plumbing, OS support, result shapes)
├── cli/          pipeline, stages, verdict, arguments/policy editor
├── analysis/
│   ├── common/   shared fixtures / runtime setup
│   ├── static/   detect-os, entropy, parsers, decoders, yara, ioc-extractor
│   └── dynamic/  hybrid-analysis (from recorded transcripts)
├── sandbox/      bwrap/filesystem/limits/seccomp/policy/monitor
├── security/     human gate
└── build/        build-result tests (packaging, entry points)
```

## Running them

```
source ~/.venv/bin/activate
pytest tests/cli tests/sandbox tests/core tests/security tests/analysis/static \
       -q --ignore=tests/analysis/static/test_entropy.py \
          --ignore=tests/analysis/static/test_pefile.py \
          --ignore=tests/analysis/static/test_yara.py
```

Current state: **258 passed, 3 collection-blocked suites** — those three
require fixture files at `/tmp/test_*.exe` (built ELF/PE artifacts) that
must be present first; they are excluded above so a regular run stays
green while the fixtures are built as described in the notes in their
headers.

## The fixtures and standards they enforce

- **policy round-trip**: `Policy.save` → `Policy.load` → deep-equal to
  defaults (`tests/sandbox/test_policy.py`);
- **argv trace**: `tests/sandbox/test_bwrap_args.py` snapshots the full
  bwrap argv — any change must be a deliberate diff, and the test asserts
  the *complete list* (order included), not a "contains" subset;
- **verdict pins**: `tests/cli/test_verdict.py` pins `required_verdict` per
  source pair (e.g. "YARA malicious + VT benign → not run") — verdict text
  drift is a test break, not a silent report change;
- **impostor / noise filtering**: `IOC_NOISE_SECTION_PREFIXES` and
  `_is_ascii_impostor` are directly driven with crafted `.debug_line` / errno
  strings — the "port 13337" encode/decode pair is asserted both ways
  (encode `0x3419` little-endian, decode back);
- **extensibility battery** (`tests/analysis/static/test_decoders.py`):
  every new decoder gets chained into `DecoderStatus` counts, so a decode
  class that silently stops succeeding is a hard failure.
