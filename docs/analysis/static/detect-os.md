# Static analysis: OS detection

`analysis/static/detect_os.py` — the smallest analyser with a big claim on
the pipeline: everything downstream inherits the OS this returns.

`DetectOS.get_os_by_file(file_path, ai=False) -> list`

1. resolves symlinks first (`realpath` symmetry),
2. derives a short description from the file's *magic bytes* — the leading
   signature (`\x7fELF`, `MZ`, the Mach-O magics, a `#!` shebang), with a
   `.sh`/`.bash` filename fallback for unrecognised scripts,
3. matches keywords against the fixed sets:

```python
os_detect_key = {
    "Windows": ["PE32+", "MS", "Windows", "MZ"],
    "Linux":   ["ELF", "LSB", "shell", "Shebang"],
    "MacOS":   ["Mach-O"],
}
```

4. returns `[os_name, None]`, `[os_name, description]` when `ai=True` (the
   human-readable magic description is appended for the long AI report),
   `["Unknown", None]` on no keyword hit, and `[None, None]` when the file
   could not be read.

> **CoreBytes 2.0:** the byte-only magic detection is ported to the native
> engine. `_header_description` calls `corebytes_engine.detect_os_format(bytes)`
> when the engine is built and falls back to the pure-Python
> `_detect_format_python` otherwise (fail closed). The two return the same
> string — enforced by `tests/parity` — and the Rust path is ~3× faster
> (`benchmarks/`). The keyword-to-OS mapping and the filename fallback stay in
> Python; the engine never sees the filename and makes no decision (invariant 9).

## Magic bytes → OS

```mermaid
flowchart TD
  F["file (symlinks resolved)"] --> MB["_header_description(): first 16 bytes"]
  MB --> ENG{"engine built?"}
  ENG -->|yes| R["corebytes_engine.detect_os_format()"]
  ENG -->|no| PY["_detect_format_python() (reference / fallback)"]
  R --> DESC["magic description"]
  PY --> DESC
  DESC --> KW{"keyword match"}
  KW -->|"ELF / LSB / shell / Shebang"| LIN["Linux"]
  KW -->|"MZ / PE32+ / MS / Windows"| WIN["Windows"]
  KW -->|"Mach-O"| MAC["MacOS"]
  KW -->|none| UNK["Unknown"]
  UNK --> NN["not a native executable (document or unsupported);<br/>sandbox() answers -2 instead of hardcoding Linux"]
```

An `Unknown` target is **not natively detonatable** — the host-OS compatibility
panel reports it, the document inspector may still claim it, and a file with no
sandbox branch returns `-2` rather than being forced through the wrong platform.

Callers:

- `core/engine.py` routes PE/ELF analysis and decides unsupported formats;
- `cli/main.py`'s compatibility panel shows "Host OS matches file target":
  the *host* is queried with `platform` and compared to this result, so a
  Windows binary on a Linux analyst's desk is reported, not just parsed
  wrongly later.

**Related docs:** [`parsers.md`](parsers.md) (the parser this result selects),
[`../../core/engine.md`](../../core/engine.md) (how the OS routes the static
stage).
