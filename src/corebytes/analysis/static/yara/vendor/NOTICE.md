# Vendored YARA rule packs

Third-party detection rules bundled with CoreBytes. These are **data** (static
hints, §2.5), never trusted to move a verdict beyond what the engine's trusted
YARA marker allows, and are licensed by their original authors.

Only files that compile standalone with this project's `yara-python` are
vendored; external-variable and module-missing rules are omitted.

| Pack | Source | Pinned commit | License |
|---|---|---|---|
| `reversinglabs/` | github.com/reversinglabs/reversinglabs-yara-rules | `e0a0be5` | MIT (see `reversinglabs/LICENSE`) |
| `signature-base/` | github.com/Neo23x0/signature-base | `a64d708` | Detection Rule License 1.1 (see `signature-base/LICENSE`) |

To refresh: re-clone the pinned commit, re-run the vendoring filter (copy only
standalone-compiling `.yar`/`.yara`), and update the commit hashes above.
