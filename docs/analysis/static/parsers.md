# Static analysis: per-file parsers (ELF and PE)

Both parsers export the same contract so the engine can swap them freely.
`SectionInfo` (`@dataclass`) is the currency:

| Field | Meaning |
|---|---|
| `name` | section name (e.g. `.text`) |
| `data` | raw bytes |
| `size` | exact byte length |
| `entropy` | Shannon 0.0–8.0 |
| `virtual_address`, `raw_offset` | where to find it |
| `is_executable` | permission-derived |
| `is_encoded` | `entropy > threshold` (currently a hard >5.0 for ELF) |

## Parser selection

`DetectOS` names the file first; `static_malware_analysis` routes on that name,
so the pass code never carries a PE/ELF branch — both parsers hand back the same
`dict[str, SectionInfo]`.

```mermaid
flowchart TD
  F["file bytes"] --> OS["DetectOS.get_os_by_file()"]
  OS -->|Windows| PE["PEFileAnalyzer.parse()"]
  OS -->|Linux ELF| ELF["ELFAnalyzer.parse()"]
  OS -->|other| DOC["document_analyzer / unsupported"]
  PE --> SIP["dict[str, SectionInfo]<br/>+ imphash / overlay / authenticode / packer hints"]
  ELF --> SIE["dict[str, SectionInfo]<br/>+ imports / libraries"]
  SIP --> PASS["engine three-pass section scan"]
  SIE --> PASS
```

## Engine path vs. reference fallback

Both parsers dispatch the structural read to `corebytes_engine` (goblin) through
`run_with_engine_fallback`, keeping the Python library (LIEF / pefile) as the
parity reference and the fail-closed fallback. The split is the same on either
side:

```mermaid
flowchart TD
  P["parse()"] --> G{"engine built AND<br/>schema_version == 1?"}
  G -->|no| REF["pefile / LIEF reference"]
  G -->|yes| RUST["engine parse_pe / parse_elf (goblin)"]
  RUST -->|"contract error (PEFormatError / 'not a valid ELF')"| RAISE["raise = parse error (fail closed, invariant 8)"]
  RUST -->|other engine error| REF
  RUST -->|ok| FACTS["SectionInfo facts — no verdict, no marker (invariant 9)"]
  REF --> FACTS
  REF -->|parse error| RAISE
```

A parse error here is caught one level up in `static_malware_analysis`: the
structural facts are dropped, but the already-attached YARA marker and OS entry
survive (fail closed on structure, never on the detection).

## `elf_analyzer.py` — LIEF / native engine

> **CoreBytes 2.0:** ELF parsing is ported to the native engine.
> `corebytes_engine.parse_elf` (built on `goblin`, pure memory-safe Rust)
> returns the structural facts — imports, libraries, sections and the
> LOAD-segment fallback — and `parse()` dispatches to it, falling back to the
> LIEF reference otherwise (fail closed). The two produce the same `SectionInfo`
> map, imports and libraries across the parity corpus — a well-formed dynamic
> ELF and a stripped (segment-only) ELF (`tests/parity`). Entropy and
> `is_encoded` are still derived in Python from each section's bytes, so the
> engine returns facts only and sets no marker (invariant 9). A `goblin` parse
> failure is a `ValueError` the caller treats as "not a valid ELF".

Class `ELFAnalyzer(file_path)`:

- `parse()` → sections, imports (dynamic symbols), linked libraries;
- `get_executable_sections() -> dict[str, SectionInfo]`
- `get_high_entropy_sections(threshold)`
- `extract_section(name) -> bytes | None`
- `get_all_sections()`

Edge behaviour:

- **big-endian ELF rejected explicitly** — the decoder pipeline assumes
  little-endian byte interpretation; a BE binary would produce garbage
  decodes, a clean "unsupported" beats wrong IoCs silently;
- **section-less stripped binaries** fall back to `[segment N]`
  pseudo-sections derived from `LOAD` program headers — the scanner still
  sees *data*, just under a synthetic name.

## `pefile_analyzer.py` — pefile / native engine

> **CoreBytes 2.0:** PE parsing is ported to the native engine.
> `corebytes_engine.parse_pe` (built on `goblin`, pure memory-safe Rust) returns
> the section facts and `parse()` dispatches to it, falling back to the `pefile`
> reference otherwise (fail closed). The two produce the same `SectionInfo` map
> across the parity corpus — a well-formed three-section image, an empty-section
> image, and one whose final section runs past the file end (the content clamps,
> matching `pefile`'s `get_data`) (`tests/parity`). The port reproduces
> `pefile`'s `FileAlignment` raw-pointer adjustment so section bytes are
> identical. Entropy and `is_encoded` are still derived in Python from each
> section's bytes, so the engine returns facts only (invariant 9). A `goblin`
> parse failure is re-raised as `pefile.PEFormatError`, so a malformed PE is
> rejected the same way on either path.

Same shape over PE files. Differences worth knowing:

- executability from the Characteristics bit `IMAGE_SCN_MEM_EXECUTE`
  (`0x20000000`), not from permissions;
- `is_encoded` uses `PE_SECTION_HIGH_ENTROPY_THRESHOLD` (5.0).

Beyond sections, the PE analyser surfaces derived triage facts, all parity-
checked against pefile on synthetic fixtures (`tests/parity`):

- **imphash** (`get_imphash`) — MD5 over the imported symbol names, byte-
  identical to pefile's (the engine ports pefile's extension-stripping and the
  oleaut32/ws2_32/wsock32 ordinal tables); `""` when the file imports nothing.
  A clustering fact for the human, never a verdict signal.
- **overlay** (`get_overlay`) — `(offset, size)` of data appended past the last
  section, matching pefile's `get_overlay_data_start_offset` (it scans the
  optional header, sections and non-security data directories).
- **Authenticode presence** (`is_authenticode_present`) — whether the security
  data directory is non-empty. Presence only; the signature is **not** validated
  (a present signature is not trust, an absent one is not malice). The engine
  does not parse the certificate blob, so a malformed/stripped signature never
  turns a real sample into "not a PE".
- **packer hints** (`get_packer_hints`) — computed in Python from the sections
  (known packer section names + high-entropy executable sections, both tunable
  in `configs.py`). A *hint* only: it is shown and gives detonation context, but
  on its own never moves a verdict (invariant 5).

## Why the identical interface matters

`engine.static_malware_analysis` selects the parser by the OS detect result
and then runs the **same three passes** on either binary type; tests can
drive one or the other through prescribed cases like "real section extract",
"non-ELF rejection", "high entropy sections" without a separate PE/ELF
policy in the pass code.

**Related docs:** [`entropy.md`](entropy.md) (the `is_encoded` gate),
[`../../core/engine.md`](../../core/engine.md) (the three passes the sections
feed), [`yara.md`](yara.md) and [`document-analyzer.md`](document-analyzer.md)
(the two trusted static scanners).
