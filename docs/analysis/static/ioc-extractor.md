# Static analysis: IoC extraction

`analysis/static/ioc_extractor.py` — the last station of the static
pipeline. It consumes whichever IOC-priority bytes the decoder pipeline
produced and turns plain/decoy bytes into *typed indicators* that the
verdict layer can print, the AI can quote, and the cache can store.

> **CoreBytes 2.0:** extraction is ported to the native engine. `extract`
> dispatches to `corebytes_engine.IocScanner` — a scanner compiled once from the
> `configs.py` patterns (the config still owns them; they are passed in, never
> duplicated in Rust) — and falls back to the pure-Python `_extract_python`
> otherwise (fail closed). The two return an identical `IOCResult` across the
> parity corpus in both `structural` modes (`tests/parity`), and the engine
> returns facts only — it computes no verdict and sets no marker (invariant 9).
> The Rust `regex` engine is linear-time, so a hostile buffer cannot trigger
> catastrophic backtracking.
>
> *Note:* the field table and method names further down this page predate the
> current code and are inaccurate (a separate docs cleanup); the authoritative
> shape is the `IOCResult` dataclass in `ioc_extractor.py`.

## extract vs. extract_best

`extract(data, structural)` turns one byte buffer into one `IOCResult` (nine
lists). `extract_best(versions)` runs `extract` over every decoded version the
pipeline produced and keeps the `IOCResult` with the most indicators — so the
decode that revealed the most wins, with no per-decoder bias.

```mermaid
flowchart TD
  subgraph One["extract(data, structural)"]
    D["bytes"] --> ST{"structural?"}
    ST -->|yes| SK["_find_socket_structures (AF_INET 0x0200)<br/>→ ips, ports"]
    ST -->|"no (raw code)"| NS["skip structures — avoids x86 false positives"]
    D --> STR["_extract_printable_strings (min length)"]
    STR --> FILT["regex filters:<br/>urls, domains, dlls, apis, commands"]
    D --> FP["_filter_file_paths (over raw bytes)"]
  end
  SK --> RES["IOCResult<br/>(ips, urls, domains, ports, socket_structures,<br/>dlls, apis, file_paths, commands)"]
  NS --> RES
  FILT --> RES
  FP --> RES
  RES --> EB["extract_best(versions):<br/>extract() each version, keep the richest result"]
```

The FP discipline lives inside the structural scan: `_is_valid_ip` drops
loopback/broadcast/multicast and the common x86-64 REX/opcode prefix bytes
(`0x40–0x4f`, `0x0f`) that machine code makes look like IPs, `_is_ascii_impostor`
rejects a `02 00` sequence that is really printable text, and
`IOC_EXCLUDED_DOMAINS` keeps `kernel32.dll` out of the domain list. The engine's
`regex` is linear-time, so a hostile buffer cannot force catastrophic
backtracking (fail closed on error → the pure-Python reference).

Every analyser returns `IOCResult` (`@dataclass`) — one instance per
analyser, never a mixed one:

| Field | Type |
|---|---|
| `ips` | list[tuple[str, int]] (str, port) |
| `urls`, `domains` | list[str] |
| `ports` | list[int] |
| `socket_structures` | list[str] (nice names like `"YouTube"`) |
| `dlls` | list[str] |
| `apis` | list[str] |
| `file_paths` | list[str] |
| `commands` | list[str] |

## Structural scans (no decoding, on any bytes)

1. **C-structures**: `ParsingIP.inet_ntoa`-style sockaddr sweep — from the
   byte stream it reads `sin_family` and detects both little-endian
   representations:
   - `02 00 <port-hi> <port-lo> <IPv4>` (sin_family=AF_INET),
   - and mirrored `<IPv4> <port-lo> <port-hi> 00 00 00 00` (older packing).
   The family byte is validated, and bytes that exactly look like the
   encoded form are stored back into the `ips` list;
2. **ports** — standalone, high ports in the byte stream (the Intel
   protocol's `>`4 recognizable `>1024` passes) so analysts can spot phases
   like `13337`, `8443`;
3. **DLL/API names** — well-known kernel32/user32/ws2_32 export names,
   matched on ASCII in any section;
4. **file paths & shell commands** — `.exe`, `/tmp/<...` grep with known
   staging suffixes;
5. **domains** — label-by-label: strings inside sections scanned by
   `binascii.a2b_*` are checked via the resolver (`socket.gethostbyname`)
   *only* when a domain-shaped string meets stricter TLD standards, then a
   quiet note whether the resolver produced an address.

## Heuristic patterns (with false-positive discipline)

| Constant | Notes |
|---|---|
| `IOC_PORT_FINAL_RESOLVABLE_VALID` | port matched only if 1–65535 and not 0.0.0.0 |
| `IOC_IPV4_GENERAL_PATTERN` | no IP4 match inside a sockaddr tree |
| `IOC_URL_PATTERN` | generic scheme: `scheme://...` / `www.` — **matches the C2 `tcp://192.168.56.1:8443` scheme**… appearing in a config string; this is why the C2 but not the decoy was caught by the plain-data pass (see `docs/core/engine.md`) |
| `IOC_ENDPOINT_PATTERN` | stricter: `scheme://IPv4:port` only — same text but is used for the **AI-overview `Embedded endpoint(s)` line**, the line the run-your-samples view really needs |

Two noise filters keep reality in check:

- `IOC_NOISE_SECTION_PREFIXES` — `.debug_`, `.strtab`, `.symtab`,
  `.shstrtab`, `.comment`, `.note.` sections identified as `found` but
  short-circuited for the *display* (see `docs/cli/verdict.md`);
- `_is_ascii_impostor(ip_bytes, port, text)` — a heuristic check whether
  some IPv4 the parser found is *really* a valid IPv4 that was fused
  against the sections' 6-byte markers, or an ASCII string of length 6
  cloaked by the parser; only impostors combined against a candidate
  "text" go to the `mail.log(..., "imp-dump")` debug note.

## `extract_encoded_ioc(analysis_content)`

The single pre-display entrypoint the engine calls after all analysers:

- `IOCResult.union(*...)` (with all `list[IXXX]` merged),
- `IOCResult.filter(query)` to shorten long IPs/domains/URLs lists down to
  the first/unique 5,
- returns one IOCResult which `display_static_finding` prints under the
  section name and `AnalysisCacheStatic` stores.

The extracted IOC list is what `required_verdict` sees as `static`
indicators — hence the "detection" depends on decoder pipeline success at
levels 1-4 (lines above «1: Url(192.168.56.1)») only, never on network
reachability.
