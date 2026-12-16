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

The full GUI/CLI suite currently reports **540 passed**. A few analysis
suites need built sample fixtures at `/tmp/test_*.exe`; see the notes in
their headers before enabling them.

One test is marked `network` (`tests/core/test_engine.py::test_osint_clean_file`):
it asks the live VirusTotal API whether a benign file is clean, so it needs
connectivity and an API key and can answer "Unknown or Unseen" on its own.
Run everything else with `-m "not network"`; CI
(`.github/workflows/ci.yml`) does exactly that, since runners have no API key.
On the refactor branch CI also builds the native engine and runs the Rust
checks (`cargo fmt`/`clippy`/`test`).

Windows path helpers are exercised on Linux too. On Linux a string like
`C:\Sandbox` is an ordinary relative path, so the decoy planter would create
a literal folder of that name in the checkout. `tests/conftest.py` redirects
the planter's roots to `tmp_path` for every test and removes any older
literal `C:\Sandbox` / `~` artifacts after the session. Never delete a real
user's downloads folder to clean up tests.

## The fixtures and standards they enforce

- **policy round-trip**: `Policy.save` → `Policy.load` → deep-equal to
  defaults (`tests/sandbox/test_policy.py`);
- **argv trace**: `tests/sandbox/linux/test_backends.py` snapshots the full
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
