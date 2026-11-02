# utils: hashing, JSON, network probe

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

## `utils/json_utils.py` — `JSONUtils`

`load_from_file` / `save_to_file` with the zero-config write path: files
get written `0o600` (mode set before first byte) and configured to not
create dotfiles (`JSON-safe pretty print with indent=2`) — the cache
(`docs/core/analysis-cache.md`) and the policy files
(`docs/sandbox/policy.md`) share this write discipline.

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
