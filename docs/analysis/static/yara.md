# Static analysis: YARA

`analysis/static/yara_analyzer.py` — the signature engine of the scanner.
Conventions carried over from the PoC: **{ string = ... ; } all pattern
blocks** and the scan strategy of multi-target hunting in **sample files
that are as close to the target as possible**.

> **CoreBytes 2.0:** YARA matching is ported to the native engine.
> `corebytes_engine.YaraScanner` (built on the `yara-x` crate, pure Rust)
> compiles one namespace per discovered rule file — same fail-closed-per-rule
> behaviour — and `scan()` dispatches to it, falling back to yara-python (the
> parity reference) otherwise. All 1054 vendored rules compile under YARA-X
> unchanged. The two paths return the same matched rules and matched pattern
> identifiers (`$a`, …) on the parity corpus — synthetic rules spanning
> string/hex/regex/nocase/`uint16`+wildcards, and the real packs scanned against
> benign/synthetic files (`tests/parity`). The engine only *reports* matches:
> the `__yara_verdict__` marker and the threat level are still decided in Python
> (invariants 5, 9). The sections below describe the PoC rule base and predate
> the auto-discovery rewrite.

## Rule base

`RULES` (a Python list of source strings):

| Rule | Concept | Side |
|---|---|---|
| `Metasploit_Meterpreter_Payload` | `systeminfo` + `getuid` + `cd %TEMP%` | attacker |
| `Evil_IP_Port_Connect` | `192.168.1.` + `13337` (combined) | my-domain |
| `ShadowPad_Genetic_Characteristic` | `CreatePipe` + `GetStartupInfo` + `Sleep(0x7D0)` + API name | my-domain |
| `What_cmd_Infected` | `cmd /c start` | my-domain |
| `Process_Downloader` | `URLDownloadToFile` + `ShellExecute` + `.exe` | my-domain |
| `Hacktool_Pass_Dumper` | `MiniDumpWriteDump` + `SeDebugPrivilege` | both sides |
| `UPX_Packed_File` | `UPX!` magic | both sides |
| `Suspicious_Ransom_Note` | `README_FOR_DECRYPT` + `YOUR FILES` | attack |

## `YaraAnalyzer.scan_file(file_path) -> list[dict]`

- `yara.compile(sources=...)` once per run, then `self.rules.match(file_path)`;
- every `Match` returns:

| Key | Type | Get value |
|---|---|---|
| `"rule_name"` | str | meta-tag for later threat triage |
| `"strings_matched"` | list[str] | e.g. `["$s1", "$s3"]` |
| `"match_location"` | list[str] | decimal file offsets |
| `"is_malicious"` | bool | from `meta` of the rule |
| `"rule"` | str | full rule source (for the AI prompt) |

- **`is_malicious` decisions are made by scanning the sample themselves**:
  `vm.payload-1` sets `+threat = malicious`, `vm.uptime` only produces a
  false-positive report (`is_malicious: False`) — match count decides
  (`YARA_THREAT_HIGH_MATCHES = 3`, `_SUSPICIOUS_MATCHES = 1`), and the
  counts are derived from hand-tuned per-rule mappings, not from the vendor.

## Integration

`is_malicious: True` anywhere in the results is one of the four flippers of
`required_verdict` (see `docs/cli/verdict.md`), which makes YARA the only
static stage that can push the verdict on its own. Everything else static
(IoC hits, entropy) is evidence — YARA output is evidence *and* a decision.
