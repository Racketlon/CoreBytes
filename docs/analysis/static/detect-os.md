# Static analysis: OS detection

`analysis/static/detect_os.py` — the smallest analyser with a big claim on
the pipeline: everything downstream inherits the OS this returns.

`DetectOS.get_os_by_file(file_path, ai=False) -> list`

1. resolves symlinks first (`realpath` symmetry),
2. runs `python-magic` (libmagic) on the bytes,
3. matches keywords against the fixed sets:

```python
os_detect_key = {
    "Windows": ["PE32+", "MS", "Windows"],
    "Linux":   ["ELF", "LSB"],
    "MacOS":   ["Mach-O"],
}
```

4. returns `[os_name]`, `[os_name, magic_text]` when `ai=True` (the
   human-readable libmagic description is appended for the long AI report),
   `["Unknown", ...]` on no keyword hit, and `[None, None]` when libmagic
   itself failed.

Callers:

- `core/engine.py` routes PE/ELF analysis and decides unsupported formats;
- `cli/main.py`'s compatibility panel shows "Host OS matches file target":
  the *host* is queried with `platform` and compared to this result, so a
  Windows binary on a Linux analyst's desk is reported, not just parsed
  wrongly later.
