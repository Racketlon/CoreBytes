# The Engine (`core/engine.py`)

The engine orchestrator: `core/engine.py` decides *which* analysers run for
a stage and normalises their results into one common shape. Each method is
explicit and short — the pipeline calls exactly one of these per stage.

| Method | Stage | What happens |
|---|---|---|
| `check_os_file_support(path)` | OS panel + mode switch | parser-family availability, symlink effort, OS detect |
| `osint(path)` | stage [1] | MD5 → VirusTotal result string |
| `static_malware_analysis(path)` | stage [2] | parser → 3-pass scan → `extract_encoded_ioc` → decoded content |
| `dynamic_malware_analysis(path)` | stage [3] | file → Hybrid Analysis submission/report |
| `sandbox(path, argv)` | stage [5] | policy resolution + `LinuxSandbox.run` |

## `static_malware_analysis` — the three passes

```
static_malware_analysis(path)
 ├─ detect OS → choose the parser (ELF w/ LIEF, PE w/ pefile)
 ├─ pass 1   high-entropy sections (entropy > THRESHOLD)
 │           → full decoder pipeline per section
 ├─ pass 2   executable sections not yet scanned → decoder pipeline
 └─ pass 3   plain-data scan on remaining sections
```

Pass 3 is the structural-engineering insight that made stageless, unencrypted
droppers visible: configuration strings never high-entropy-hide, they are
plain text in low-entropy sections. The pass compares each section name
against the already-scanned lists and, when the data is long enough, runs
`_extract_printable_strings` and searches URL/domain-shaped strings:

```python
SectionInfo(name='.data', entropy≈1.6)
   → plain text: 'mettle -U service-sync -u tcp://192.168.56.1:8443 -d 0'
   → IOCResult.urls: tcp://192.168.56.1:8443   ← caught by IOC_URL_PATTERN
```

The pass emits `"Plain data section: <name>:"` panels **only** when it
actually finds urls/domains — low-entropy-but-boring sections cost
nothing to inspect and produce no display noise.

## Reports radius

`static_malware_analysis` reports *facts* and *evidence*, never suspicion:

- paragraphs and layouts live in the analyser modules
  (`docs/analysis/static/*.md`);
- what reaches the required verdict:
  - YARA result — evidence **and** decision (`is_malicious`)
  - Hybrid Analysis verdict value — decision
  - VirusTotal bucket — decision
  - sandbox findings — decision
  (always with the same weight, see `docs/cli/verdict.md`).

## Design rule: each pass announces its own scan pattern

The three-pass structure answers a design question rather than a
preference: each pass reports which *sections it considered* (title of its
findings: `sectionHint(...)`-style prefixed = pass 1, `pass-2`/`pass-3`
suffixed lines), so a review of the stdout can see which no-scan path a
section took and a test of any section can be traced back to one expected
station — see also the plain-data example in
`docs/workflows/full-trip-service-sync.md`.
