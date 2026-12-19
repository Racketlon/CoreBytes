# OSINT: VirusTotal client (`osint/virustotal.py`)

The reputation channel of stage [1]: one MD5 lookup, no upload of the
 analysed material.

## Flow

```
run_osint → engine.osint(path)
   ├─ md5 = Hashing.get_md5(path)          (utils/hashing.py)
   └─ report = VirusTotalBundle(API key from config: get_env_key("VIRUSTotal_API_KEY")))
        │  two-call API: GET /files/<md5>   (never POST: analysis-respectful)
        ├─ verdict string, per response category:
        │    0 → benign bucket string
        │    1 → suspicious bucket string
        │    2 → known-malicious bucket string
        │    "None" key → No Internet report
        └─ panel text — the panel the pipeline prints before the static stage
```

```mermaid
flowchart TD
  F["file"] --> NET{"internet?"}
  NET -->|no| NI["['No Internet'] → re-checked next run, never cached"]
  NET -->|yes| MD5["MD5(file) → GET /files/&lt;md5&gt; (lookup only, never upload)"]
  MD5 --> R{"response"}
  R -->|"malicious > 0 or suspicious > 0"| MAL["[label, category] → verdict flips → stop"]
  R -->|"stats all 0"| CLEAN["['Clean']"]
  R -->|NotFoundError| UNK["['Unknown or Unseen'] → re-checked next run"]
```

A VirusTotal hit **does move the verdict**: both the known-malicious and the
suspicious buckets are read as scanner facts by `cli/verdict.py` (unlike raw
static suspicion, which never convicts alone). The volatile answers — `No
Internet` and `Unknown or Unseen` — deliberately claim no cache stage, so they
are re-checked rather than frozen.

## Why MD5-first matters here

VirusTotal's indexed size by *hash* is far larger than by *upload* (samples
are mirrored by analysers all over), while it makes a destructive upload of
sample bytes unnecessary: retrieval-by-hash preserves both the standard
workflow (report the verdict for the exact bytes hashed) and the "don't
feed the Analyst Cloud" principle. Upload-based submits are only the
right approach when a sample is not indexed; this client does not
auto-upload at all — nothing is ever send from a user to VT just because
he wants to know whether a file looks malicious.

## Face of the pane: as sidebar only, never a blocker

A VT hit *is* a scanner fact: the verdict flipper reads both
known-malicious and suspicious buckets (see `docs/cli/verdict.md`). What VT
does *not* deliver, by contract, is the full static context — introspection
below the hash layer belongs to the local scanner stages.
