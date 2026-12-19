# utils: hashing, JSON, network probe

Three small, single-purpose helpers the pipeline leans on at the edges —
identity (hashing), parsing the remote scanners' JSON (json_formatter), and the
reachability probe that lets the remote scanners fail soft. Durable `0o600`
state is written by its owner (the cache in `core/analysis_cache.py`), not here.

```mermaid
flowchart LR
  subgraph H["utils/hashing.py — Hashing"]
    SHA["get_sha256"]
    MD5["get_md5"]
  end
  subgraph J["utils/json_formatter.py — JSONFormatter"]
    JF["virustotal_format / hybrid_analysis_format<br/>get_data (parse the API JSON into Engine facts)"]
  end
  subgraph N["utils/network.py — Network"]
    NET["check_internet_access(host, port, timeout)"]
  end

  SHA --> CACHE["core analysis-cache key"]
  SHA --> HA["Hybrid Analysis submission"]
  SHA --> TRUST[".trusted marker (bytes-bound)"]
  MD5 --> VT["VirusTotal lookup (MD5-keyed index)"]
  JF --> ENGF["Engine OSINT / dynamic facts"]
  NET --> VT
  NET --> HA
  NET -.->|"raise → 'no service', run continues without the stage"| SOFT["fail-soft, never a crash"]
```

## `utils/hashing.py` — `Hashing`

Static methods over stream-chunked reads (MD5 uses
`HASHING_MD5_BLOCK_SIZE = 4096`, SHA-256 via `hashlib.file_digest` —
so a multi-gigabyte sample cannot OOM the analyst):

| Method | Algorithm | Used for |
|---|---|---|
| `get_sha256` / `get_md5` | SHA-256 / MD5 | cache key (SHA), VirusTotal (MD5), Hybrid submission (SHA), AI prompts |
| `get_sha1` / `get_sha512` | SHA-1 / SHA-512 | reference features in the long reports |

MD5 stays in the front-row functions because VT's index is MD5-keyed —
nothing here trusts MD5 for storage; the cache key is always SHA-256.

## `utils/json_formatter.py` — `JSONFormatter`

A *parser*, not a file writer: it turns the raw JSON the remote scanners
return into the structured shape the `Engine` consumes.

| Method | Turns | Into |
|---|---|---|
| `get_data(file, section)` | a stored/returned JSON blob | one section (or the whole object) |
| `virustotal_format(resp)` | a VirusTotal response | `[name, stats, …, file_type, hash, categories]` |
| `hybrid_analysis_format(resp)` | a Hybrid Analysis report | `[av_detect, vx_family, threat_score, verdict, signatures]` |

Durable JSON state is written by whoever owns it, with the `0o600` discipline in
one place: the analysis cache (`core/analysis_cache.py`) does an atomic
`tmp.write_text(json.dumps(..., indent=2, sort_keys=True))` then replace — see
[`../core/analysis-cache.md`](../core/analysis-cache.md). `JSONFormatter` never
touches the disk.

## `utils/network.py` — `Network`

One-purpose helper for the "No Internet" handling used by both remote
scanners:

- `check_internet_access(host, port, timeout) -> bool`;
- a connection attempt that raises inside that helper is recorded as
  *no service* and never as *checking failed* (the pipelines print
  "network layer unreachable, continuing without <service>" and the run
  continues without that stage's facts).

Deliberate non-features: no auto-retry (the scanner stages already carry
their own intervals), no DNS pre-warming, no proxy support — the client
talks straight to the targets or reports it didn't.
