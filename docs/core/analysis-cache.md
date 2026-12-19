# The analysis cache (`core/analysis_cache.py`)

One JSON file, digest-keyed: `~/.corebytes/analysis-cache.json`. The cache
is the reason a second run of the same sample costs neither time nor
reputation: stage coverage is tracked per hash, and the pipeline skips
exactly the stages already covered.

## Lookup flow

```mermaid
flowchart TD
  F["file bytes"] --> H["SHA-256 (utils/hashing, streamed)"]
  H --> G["get(digest, want)"]
  G --> LD{"store parses as a dict?"}
  LD -->|"corrupt / missing"| EMPTY["empty cache = MISS (fail closed on read)"]
  LD -->|yes| E{"entry for digest?"}
  E -->|no| MISS["MISS → run the wanted stages"]
  E -->|yes| BL{"blocked?"}
  BL -->|yes| REFUSE["return entry → REFUSE,<br/>any stage selection (even --no-vt)"]
  BL -->|no| COV{"want ⊆ covered stages?"}
  COV -->|yes| HIT["HIT → print stored lines, skip those stages"]
  COV -->|no| MISS
```

A `blocked` entry never re-runs and never has to re-earn its flag through stage
coverage — the flag already decided the fate of these bytes; `--no-cache` is the
only way to force a fresh look. A corrupt store reads as empty (a safe miss), but
a *mutation* copies the unparseable bytes to a `.corrupt-*` sidecar first so a
standing block is never silently wiped (fail closed, §2.8).

## Keying and write-wrapping

- key = SHA-256 over the full file bytes — hashed by the shared utils
  hasher (`utils/hashing.py`, streamed — no `file.read()` of monster
  sizes);
- the directory is `mkdir`ed on demand with `CACHE_MODE_DIR = 0o700`, the
  file written with `OsFile` mode `CACHE_MODE_FILE = 0o600`;
- writes are always *merge-writes*: a stage's facts update its record
  without clobbering the other stages' keys.

## Record layout

| Field | Meaning |
|---|---|
| `ai`, `osint`, `dynamic`, `stages`, `static_titles` | one condensed line per stage — what is shown by the cache-hit panel |
| `blocked` | hard flag; `true` means "this file was behaviour-stopped, never execute it again" |
| `sandbox_file` | the SHA-256 the detonated run used |

The condensed lines are how `run_pipeline`'s cache-hit panel prints the
previous run's *sum* (scanner fact + static panels + sandbox result) without
touching the analysers at all.

## Two rules the cache exists to enforce

1. **Skip, don't redo.** Stages in `stages` covered = not re-run; the static
   panels stored (`static_titles`) are prepared for quick AI recall.
2. **Refuse on `blocked`.** A flagged verdict is a refusal, served on later
   runs so it cannot be talked away by a different stage selection. The flag
   is derived from the stored stage evidence, not trusted blindly: the GUI
   re-derives it on startup (`repair_cache_flags`) and on every cache hit so
   a stale flag from an old build, a bare-string OSINT value or a
   non-detection cloud verdict such as "whitelisted" can no longer keep a
   clean file flagged. Both UIs use the same verdict rules for this.

## Clearance paths (and where they deliberately stop)

Cache lookup only happens for files whose *size* is under a sanity cut (the
engine reports >2 GB samples as "too large to cache"), because the cache is
part of the protective workflow (files this big are scanned by hand instead)
and is never itself the trust boundary — that role stays with per-run
`required_verdict` + sandbox reality.

**Related docs:** [`engine.md`](engine.md) (the stages the cache records),
[`../cli/verdict.md`](../cli/verdict.md) (where the `blocked` flag is re-derived).
