# The Rust workspace and the native engine

This page is the deep dive for contributors working on CoreBytes 2.0's Rust
side: the Cargo workspace, the native analysis engine (`corebytes_engine`), the
versioned fact schema (`corebytes_schema`), and the Python ↔ Rust boundary that
joins them. The split is deliberate and load-bearing: **Python stays the
application and owns every decision; Rust takes only the parts that touch
hostile bytes or the OS boundary** — file parsers, entropy, strings/IoC
extraction, YARA matching. Rust returns *parsed facts in a versioned schema*. It
never computes a verdict, never picks a policy, never sets a trusted marker, and
a panic, parse error or schema mismatch is treated as a **parse error = fail
closed, never "clean"** (CLAUDE.md §2 invariant 9, §3.2).

- Code: `rust/` (one Cargo workspace, one `Cargo.lock`).
- Python side of the boundary: `src/corebytes/analysis/rust_engine.py`.
- Callers: the static analysers under `src/corebytes/analysis/static/`.

> **Why a boundary at all.** A parser that reads attacker-controlled bytes is
> the highest-value target in the system. Rust gives it memory safety
> (`#![forbid(unsafe_code)]` on the parser crates) and bounded, panic-free error
> handling at the FFI edge; Python keeps the decision logic, which is where the
> security invariants live and where they are read under review. The boundary is
> kept **coarse** — one call per analyser, not one per field — so it could later
> become IPC (a separate process, or the privileged helper) without rewriting a
> single caller.

---

## Workspace layout

The workspace (`rust/Cargo.toml`) has four members on the **stable** toolchain,
sharing one `Cargo.lock`. The eBPF tracer is a fifth, nightly crate that is
*excluded* so the engine/schema/helper never pull in the nightly + BPF-target
toolchain it needs.

| Crate | Kind | Owns | Deep dive |
|---|---|---|---|
| `corebytes_schema` | serde lib | The versioned fact types shared with Python + the helper IPC menu. Carries `SCHEMA_VERSION`. | this page |
| `corebytes_engine` | PyO3 extension | Parsers (ELF/PE via `goblin`), entropy, strings/IoC, YARA-X, decoders. Returns facts only. | this page |
| `corebytes_helper` | cargo binary | The privileged helper — "a fixed menu, not a shell" (invariant 11). Typed cgroup ops over a local socket. | [helper](../sandbox/helper.md) |
| `corebytes_box_launcher` | cargo binary | Windows minimal-env box launcher. **Not** a PyO3 module — a plain exe bundled into the Windows package. | [windows](../sandbox/windows.md) |
| `corebytes_ebpf` | nightly lib (excluded) | aya eBPF tracer programs (Linux evidence stream). | [ebpf](../monitoring/ebpf.md) |

```mermaid
flowchart TB
    subgraph py["Python — owns every decision"]
        PIPE["pipeline / engine / analysers"]
        VERD["verdict rules + human gate"]
        LOADER["rust_engine.py<br/>(loader + version gate)"]
    end
    subgraph ws["rust/ workspace (stable, one Cargo.lock)"]
        SCHEMA["corebytes_schema<br/>versioned fact types + SCHEMA_VERSION"]
        ENGINE["corebytes_engine (PyO3)<br/>parsers, entropy, IoC, YARA, decoders"]
        HELPER["corebytes_helper<br/>privileged menu (socket)"]
        BOX["corebytes_box_launcher<br/>Windows minimal-env exe"]
    end
    EBPF["corebytes_ebpf<br/>(nightly, excluded)"]

    PIPE --> LOADER
    LOADER -->|"import + schema check"| ENGINE
    ENGINE -->|"facts {schema_version}"| LOADER
    LOADER --> PIPE
    PIPE --> VERD
    ENGINE -. "builds dicts from" .-> SCHEMA
    HELPER -. "IPC types from" .-> SCHEMA
    py -.->|"local socket (invariant 11)"| HELPER
    ws -.-> EBPF

    classDef note fill:#eef,stroke:#88a;
    class EBPF note;
```

`#![forbid(unsafe_code)]` is set on `corebytes_schema` and the parser crate.
`[profile.release]` uses `strip = true` + `lto = "thin"` for a small bundled
module.

---

## The versioned fact schema (`corebytes_schema`)

Every payload the engine hands back to Python is built from a type in this
crate, and the crate carries one constant:

```rust
pub const SCHEMA_VERSION: u32 = 1;
```

Bump it whenever **any** fact type changes shape. The Python loader pins the
same number (`EXPECTED_SCHEMA_VERSION`); a mismatch means the bundled engine and
the Python layer disagree on fact shapes, which is a parse error, never "clean".

The fact types are plain serde structs that mirror, field for field, the Python
dataclasses the analysers already use, so the two agree on the parity corpus:

- `EngineInfo` — `{schema_version, engine_version}`; the smallest payload, used
  to prove the boundary end to end.
- `Section` — `{name, data, virtual_address, raw_offset, is_executable}`. Note
  what is **absent**: entropy and `is_encoded` are *not* here. Python derives
  them from `data`, so the threshold stays in Python (invariant 9).
- `ElfFacts` — `{imports, libraries, sections, load_segments}`.
- `PeFacts` — `{sections, imphash, overlay_offset, overlay_size,
  has_authenticode}`. `has_authenticode` is presence only — the signature is not
  validated.
- `IocFacts` / `SocketStructure` — the nine IoC fields; an IP/port pair and
  where it was found is a *fact*, never a judgement that the host is malicious.

The same crate also holds the helper's IPC menu (`helper.rs`:
`HelperRequest`/`HelperOp`/`Outcome`, `HELPER_PROTOCOL_VERSION`). That protocol
version is **separate** from `SCHEMA_VERSION` — the privileged menu evolves
independently of the parser fact schema — and belongs to the
[helper](../sandbox/helper.md), not the engine boundary.

---

## The PyO3 boundary (`corebytes_engine`)

Each exported function takes **bytes or a path** and returns a **plain dict**
built from a `corebytes_schema` type. Errors map to a Python exception; nothing
panics across the FFI edge (`PyResult` everywhere, no `unwrap`/`expect` on data
from a file, every length and offset bounded). The exported surface:

| Export | Input | Returns | Python reference it ports |
|---|---|---|---|
| `schema_version()` | — | `int` (the `SCHEMA_VERSION`) | — (boundary introspection) |
| `engine_version()` | — | `str` (Cargo pkg version) | — |
| `info()` | — | `{schema_version, engine_version}` | — |
| `shannon_entropy(data)` | `bytes` | `float` in `[0,8]` | `Entropy.calculate_shannon_entropy` |
| `detect_os_format(data)` | `bytes` (header) | description `str` | `DetectOS._detect_format_python` |
| `parse_elf(data)` | `bytes` | `{imports, libraries, sections, load_segments}` | `ELFAnalyzer.parse` (via `goblin`) |
| `parse_pe(data)` | `bytes` | `{sections, imphash, overlay_offset, overlay_size, has_authenticode}` | `PEFileAnalyzer.parse` (via `goblin`) |
| `math_decode(data, threshold)` | `bytes` + float | `{method, key, printable_ratio, decoded}` or `None` | `MathDecoder` |
| `format_decode(data)` | `bytes` | `{encoder_type, decoded}` or `None` | `FormatDecoder` |
| `IocScanner(...).extract(data, structural)` | config patterns → `bytes` | the nine `IOCResult` fields | `IOCExtractor` |
| `YaraScanner(sources).scan(data)` | rule sources → `bytes` | `{rule: ["$a", …]}` | `YaraAnalyzer` (YARA-X) |

A few boundary rules the code enforces, worth knowing before you add an export:

- **Facts only, decision-free.** `detect_os_format` returns a byte-derived
  description; the keyword-to-OS mapping stays in Python. `parse_pe` returns the
  imphash and overlay facts; the packer heuristic stays in Python. `YaraScanner`
  returns which patterns matched; the `__yara_verdict__` marker and threat level
  stay in Python (invariants 5, 9).
- **Thresholds and patterns are passed in, never duplicated.** `IocScanner`'s
  regexes come from the Python config at construction; `math_decode` takes the
  printable-ratio threshold on every call. No second hard-coded copy (§6).
- **Fail closed in the parser.** `parse_elf` raises `ValueError("Big-endian ELF
  not supported")`; a per-rule YARA compile failure is skipped and recorded, not
  fatal, so one bad rule pack cannot disable the scanner.
- **Coarse.** One call does a whole analyser's parse. `elf.rs`/`pe.rs` are `pub`
  only so the `fuzz/` crate can reach their pure entry points — that exposes no
  new capability.

### How a Python analyser calls in

The call is one coarse hop with a Python fallback. The PE analyser is the
reference pattern (`pefile_analyzer.py`):

```python
run_with_engine_fallback(
    lambda: self._parse_rust(raw),      # native path
    lambda: self._parse_python(raw),    # pure-Python reference
    context="parse_pe",
    reraise=(pefile.PEFormatError,),    # the analyser's parse-error contract
)
```

`_parse_rust` makes exactly one engine call (`self._engine.parse_pe(raw)`), then
Python builds each `SectionInfo` and derives entropy/`is_encoded` from the
returned bytes. A genuine "not a PE" result (`ValueError` → re-raised as
`PEFormatError`) propagates from *both* backends identically; any **other**
engine error degrades to the Python reference so analysis still completes —
never to "clean" (invariant 9). Leaf analysers that cannot fail this way
(`Entropy`, `DetectOS`) just hold `self._engine = load_engine()` or `None` and
branch per call.

```mermaid
sequenceDiagram
    participant A as "Python analyser"
    participant L as "rust_engine.py"
    participant E as "corebytes_engine (Rust)"
    A->>L: "load_engine() (once)"
    L->>E: "schema_version()"
    E-->>L: "1"
    L->>L: "== EXPECTED_SCHEMA_VERSION?"
    Note over L: "mismatch/import error -> RustEngineUnavailable (fail closed)"
    L-->>A: "module handle"
    A->>E: "parse_pe(bytes) / shannon_entropy(bytes) / ..."
    E-->>A: "facts dict {includes nothing a sample can forge}"
    A->>A: "derive entropy, is_encoded, markers -> verdict (Python)"
```

---

## The version gate (`rust_engine.py`)

`rust_engine.py` owns the Python side of the boundary. It is small on purpose:

- `load_engine()` — imports `corebytes_engine`, calls `schema_version()`, and
  raises `RustEngineUnavailable` if the import fails, the call fails, or the
  reported version ≠ `EXPECTED_SCHEMA_VERSION`. Each of those is a fail-closed
  path: an unbuilt engine, a wrong-ABI module, a foreign module answering the
  name, or a schema drift all refuse to produce facts rather than misinterpret
  them.
- `run_with_engine_fallback(engine_call, python_call, *, context, reraise)` —
  the per-call complement: run the native path; let a *contract* exception
  (`reraise`) propagate (both backends raise it), but turn any other engine
  error into a logged fall-back to the Python reference. The fallback does the
  *same* analysis parity guarantees, only slower.
- `engine_available()` — a non-raising wrapper for code choosing a path.

`corebytes --engine-info` (handled in `cli/main.py`) is the operator-facing
probe: it calls `load_engine()` and prints either
`native engine: present (version …, schema …)` or `not available, using the
pure-Python path (<reason>)`, then exits. It is diagnostic only — it never
changes analysis behaviour.

```mermaid
flowchart TD
    START["analyser needs facts"] --> IMP{"corebytes_engine<br/>imports?"}
    IMP -->|no| FC["RustEngineUnavailable<br/>= parse error / fail closed"]
    IMP -->|yes| VER{"schema_version ==<br/>EXPECTED (1)?"}
    VER -->|no| FC
    VER -->|yes| CALL["call engine fn(bytes/path)"]
    CALL --> ERR{"outcome?"}
    ERR -->|"facts dict"| OK["facts -> Python derives verdict"]
    ERR -->|"contract error<br/>(e.g. PEFormatError)"| CONTRACT["propagate: the agreed 'not valid X' answer"]
    ERR -->|"panic / other error"| PYREF["Python reference path<br/>(same facts, slower)"]
    FC -.->|"leaf analysers"| PYREF
    FC -.->|"no fallback available"| DET["fall back to hardest policy (detonate)"]

    classDef bad fill:#fee,stroke:#c66;
    class FC,DET bad;
```

---

## The migration rule

A Python analyser is **replaced** only after its Rust port returns identical
facts on the parity corpus (`tests/parity/`) **and is not slower**. Until both
hold, both implementations exist and the **Python one is the reference** — it is
kept indefinitely as the thing the port is checked against and as the
fail-closed fallback path. Do not delete a `_shannon_entropy_python` or a
`_parse_python` to "clean up"; the fallback and the parity oracle depend on it.

Every Rust parser also gets a `cargo fuzz` target. A fuzz crash is a security
bug: fix it, then keep the crashing input (synthetic bytes only) as a regression
test. The existing Python tests must keep passing **unchanged** when an analyser
switches to Rust.

---

## How the engine ships

`maturin` builds `corebytes_engine` into a wheel, which is installed into the
build venv so PyInstaller can bundle the compiled module. The Linux
(`installers/build_corebytes.sh`) and Windows
(`installers/build_corebytes_windows.ps1`) build scripts both run `maturin
build --release`, install the resulting `corebytes_engine-*.whl`, and pass
`--collect-all=corebytes_engine` so the native module lands in the frozen app;
the Windows build additionally compiles `cb_box_launcher.exe` and `--add-binary`
s it into the package. If the engine is missing at runtime the app still works —
every analyser falls back to its Python reference, slower but identical. Build
output (`target/`, `*.so`, `*.pyd`) is never committed.

---

## Related docs

- [Architecture map](../architecture.md) — where the engine sits in the whole pipeline.
- [Privileged helper](../sandbox/helper.md) — the `corebytes_helper` menu and its IPC protocol.
- [Windows detonation internals](../sandbox/windows.md) — the `corebytes_box_launcher` role.
- [eBPF tracer](../monitoring/ebpf.md) — the excluded nightly crate.
