# Static analysis: the confined UPX unpacker

`analysis/static/packer_unpacker.py` — turns a weak *"this file is packed"* hint
into a precise reading of the real payload. A UPX-packed sample is a compressed
blob: entropy sees noise, strings sees nothing, YARA matches the stub, not the
code. This module unpacks it **inside a throwaway sandbox** so the existing
static analysers (entropy, strings, IoC, YARA) read the true bytes — and because
unpacking runs the packer's own decompressor over hostile input, it does so
confined and fails closed on anything it cannot cleanly unpack.

---

## Why confinement is the whole point

`upx -d` is not a parser — it *executes* UPX's decompression logic over
attacker-controlled bytes, and UPX has shipped memory-safety CVEs. Running it on
the host to "peek inside" a sample would be exactly the convenient-shortcut-in-a-
security-layer that CLAUDE.md §1 and §8 forbid: the parts that touch hostile
bytes go in a box.

So `_build_unpack_argv()` runs upx in a bubblewrap jail that mirrors the
detonation stack's posture, not a softer one:

| bwrap flag | Why |
|---|---|
| `--unshare-all` | no network, no IPC; its own pid/mount/user namespaces. A packed file that exploits upx to call home finds no route. |
| `--clearenv` | upx inherits no operator environment (no API keys, no identity). |
| `--ro-bind /usr` (+ `/bin`, `/lib`, `/lib64` try) | just enough read-only system to *run* upx; nothing writable. |
| `--ro-bind <sample> /in/sample` | the hostile input is read-only at a **fixed** in-box path. |
| `--bind <work_dir> /out` | the single writable location — where the payload lands. |
| `--cap-drop ALL`, `--die-with-parent`, `--new-session` | no capabilities; the box dies with CoreBytes. |

The sample path appears only as a bind *source*; upx is handed the fixed
`/in/sample` / `/out/unpacked` paths, never a sample-derived string on its
command line (the spirit of invariant 11 — never build a command from sample
input). A crafted packed file that exploits upx reaches only that disposable box.

---

## Detection → confined unpack → re-scan

Detection is two independent, cheap signals, kept deliberately separate from the
unpack:

- **Structural hint** — `PEFileAnalyzer.get_packer_hints()` flags packer section
  names (`PACKER_SECTION_NAMES`: `upx0`, `.aspack`, `themida`, `.vmp0`, …) and
  high executable-section entropy (`PACKER_EXEC_ENTROPY_THRESHOLD`). This is a
  *hint* shown to the human; on its own it never moves a verdict (invariant 5).
- **Unpack gate** — `is_upx_packed()` requires **both** the UPX magic
  (`UPX_MAGIC`, `b"UPX!"`) and the stub banner (`UPX_BANNER`) anywhere in the
  file. Requiring both keeps a stray `UPX!` byte run in unrelated data from
  triggering an unpack. The check is a raw byte scan, so it works for PE and ELF
  alike, independent of any format parser.

`unpack(file_path, work_dir)` then runs the confined `upx -d` and returns an
`UnpackResult`. On success (`unpacked_path` set), the static analysers re-run on
the real payload; on **any** failure, `unpacked_path` is `None` and the caller
analyses the original packed bytes.

```mermaid
flowchart TD
  A["sample bytes"] --> B{"is_upx_packed()<br/>UPX magic AND banner?"}
  B -->|no| Z["analyse the bytes as-is<br/>(packer section hint may still fire)"]
  B -->|yes| C{"upx and bwrap present?"}
  C -->|no| F["fail closed:<br/>reason = upx-/bwrap-unavailable<br/>unpacked_path = None"]
  C -->|yes| D["confined 'upx -d' in a throwaway bwrap box<br/>(no net, ro system, /out writable)"]
  D --> E{"exit 0, output exists,<br/>within timeout, not oversize?"}
  E -->|"no (upx-refused / timeout / oversize / error)"| F
  E -->|yes| G["unpacked payload at work_dir/unpacked"]
  G --> H["re-scan the REAL bytes:<br/>entropy · strings · IoC · YARA"]
  F --> Z
  H --> I["richer static facts → the human + later detonation context"]
  Z --> I
```

---

## Fail closed — a file you can't unpack is never "clean"

Every non-success path returns an `UnpackResult` with `unpacked_path=None` and a
short, non-sensitive `reason` code, so the caller reads the packed bytes and
**never** infers "clean" off a failed unpack (invariant 8):

| `reason` | Trigger |
|---|---|
| `not-packed` | the file lacks a UPX marker |
| `upx-unavailable` / `bwrap-unavailable` | a required tool is missing — notably, no bwrap means *refuse to run upx on hostile bytes at all*, never a host fallback |
| `upx-refused` | non-zero exit or no output — upx rejects a tampered/forged header, a trick malware uses to defeat `upx -d` |
| `timeout` | slower than `PACKER_UNPACK_TIMEOUT_SECONDS` |
| `oversize` | the payload exceeds `PACKER_MAX_UNPACK_BYTES` — a decompression-bomb guard (a tiny packed file must not yield a huge payload); the partial output is discarded |
| `error` | any other exception; the module catches everything and reports it as a fail-closed result |

The `reason` is context shown to the human, **never** trusted as evidence.

---

## Where it sits — and what it is not

Unpacking is **preprocessing, never a verdict mover**. This module computes no
verdict and sets no trusted marker (`__yara_verdict__` / `__document_verdict__`
are still attached by the real analysers, now reading the true bytes). It only
reveals more bytes for the existing analysers and the two trusted scanners to
judge — exactly the invariant-5 posture: static suspicion, even an unpacked
payload full of suspicious strings, never blocks on its own; observed sandbox
behaviour and network reputation still move the verdict. The Python ↔ Rust
boundary is untouched (invariant 9): this is plain Python orchestration around an
external tool.

> **Integration note.** `packer_unpacker.py` is a self-contained, unit-tested
> building block (`tests/analysis/static/test_packer_unpacker.py`) with a single
> entry point, `unpack(file_path, work_dir) -> UnpackResult`. The structural
> *detection* side (`get_packer_hints`) is already consumed by `PEFileAnalyzer`;
> a contributor wiring the confined unpack into the static stage should call it
> as a pre-step before the entropy/strings/IoC/YARA analysers and feed them
> `unpacked_path` when it is set, falling back to the original path otherwise.

**Related docs:** [entropy](entropy.md) · [parsers (ELF/PE)](parsers.md) ·
[YARA](yara.md) · [IoC extraction](ioc-extractor.md) · [tunable thresholds](../../config/configs.md)
