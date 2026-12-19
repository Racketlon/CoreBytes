# Static analysis: the decoder pipeline

The decoder pipeline — `decoder_analyzer.py` plus `decoders/` — tries to
reverse the encoding layers between raw section bytes and readable
shellcode/config strings. It is small by design: three concrete decoders
built on one ABC, orchestrated by one analyzer.

> **CoreBytes 2.0:** the `MathDecoder` and `FormatDecoder` are ported to the
> native engine. `corebytes_engine.math_decode(data, threshold)` runs the
> single-byte brute force and `format_decode(data)` the text-format detection;
> `decode()` dispatches to them, keeping the pure-Python `_decode_python` as the
> parity reference and the fail-closed fallback. The printable-ratio threshold
> is passed from the Python config, never duplicated in Rust. The two paths
> return the same `DecoderResult` on the parity corpus plus 600 random
> XOR/base64/hex stress inputs (`tests/parity`); the base64 decoder is
> configured to allow non-canonical trailing bits so it matches Python's lenient
> `b64decode` byte-for-byte. Decoders return *facts* only — the caller still
> judges the output (invariant 9). The format detection is ~3.3× faster.
>
> The math brute force uses a **histogram** shortcut: every transform is a
> bijection on the byte space, so a key's printable ratio is a one-time
> O(256)-per-key fold over the input's byte histogram, and the order-sensitive
> letter-run pass runs only for the few keys that clear the ratio gate. This is
> an exact-parity speedup (same selection) that makes a multi-megabyte section
> cheap — sub-millisecond on high-entropy data, ~0.1 s/MiB on fully decodable
> text — so the analyzer window (`DECODER_MAX_DECODE_BYTES`) is raised from 1 MiB
> to 8 MiB. The pure-Python fallback stays O(keys·bytes), so it re-caps to the
> old 1 MiB window (`DECODER_PY_MAX_DECODE_BYTES`); `UnicornDecoder` caps its
> input to its 1 MiB emulated code region.
>
> **Engine-then-Python, per call.** Every ported analyser runs the engine and,
> on *any* unexpected engine error, falls back to the Python reference for that
> call (`rust_engine.run_with_engine_fallback`) — so a Rust bug degrades to
> "slower", never to a missing or "clean" result (invariant 9). A genuine
> parse-error verdict (e.g. `PEFormatError`, "not a valid ELF") is the analyser's
> contract and propagates from both backends unchanged. `UnicornDecoder` stays
> in Python (emulation).

## The pipeline

Every decoder runs on the *same* input bytes (truncated to the budget), each in
its own `try`, and the complete `versions` dict — `None` per failure — is handed
to the IoC extractor, which picks the richest decode. Nothing short-circuits: the
pipeline never loses which decoder produced what.

```mermaid
flowchart TD
  B["section bytes (capped at MAX_DECODE_BYTES)"] --> MD["MathDecoder<br/>XOR/ADD/SUB/ROL/ROR × 255 keys"]
  B --> FD["FormatDecoder<br/>Base64 / hex / UTF-16-LE"]
  B --> UG{"high_entropy OR yara_matched<br/>OR len >= 64 ?"}
  UG -->|yes| UD["UnicornDecoder (CPU emulation — the arm condition)"]
  UG -->|no| SK["unicorn_decoder = None"]
  MD --> V["versions dict<br/>{math_decoder, format_decoder, unicorn_decoder}"]
  FD --> V
  UD --> V
  SK --> V
  V --> BEST["IOCExtractor.extract_best(versions)<br/>run extract() per version, keep the most IOCs"]
```

Unicorn arms only on that gate because emulation is the expensive decoder; the
cheap decoders get first claim and the emulator wakes only when there is reason
to expect a self-modifying stub. Decoders return *facts* — the caller still
judges the output (invariant 9).

## The files

| File | Class | Job |
|---|---|---|
| `decoders/base_decoder.py` | `BaseDecoder` (ABC) | the decoder contract: `decode(shellcode) -> DecoderResult` |
| `decoders/decoder_result.py` | `DecoderResult` | result dataclass (success, decoded bytes, name, metadata, error) |
| `decoders/math_decoder.py` | `MathDecoder` | single-byte math brute force |
| `decoders/format_decoder.py` | `FormatDecoder` | text-encoding detection (Base64 / hex / UTF-16-LE) |
| `decoders/unicorn_decoder.py` | `UnicornDecoder` | emulation for self-modifying / multi-byte stubs |
| `decoder_analyzer.py` | `DecoderAnalyzer` | runs the three, guards the budget, returns all versions |

## The three decoders

### `MathDecoder` — single-byte math brute force

msfvenom-style single-byte encoders: **XOR, ADD, SUB, ROL, ROR with all
255 keys each**. For every candidate it measures the printable-ASCII
ratio (via a 256-byte `translate` table — C speed, no per-byte Python
loop) and returns the best candidate only when it beats
`MATH_DECODER_PRINTABLE_THRESHOLD` (0.4). Multi-byte repeating keys
(Vigenère-style) are deliberately out of scope — that's the Unicorn
decoder's job.

### `FormatDecoder` — text-encoding detection

Detects *before* decoding, per format with its own heuristic: standard
Base64 (with `=` padding), hex strings (either case), and UTF-16-LE
(null every other byte). The attack model it covers: shellcode passed
through text encodings to survive constrained fields (HTTP headers,
registry values) or to slip past network sensors.

### `UnicornDecoder` — emulation, the expensive last resort

Maps the shellcode into Unicorn's memory (`CODE_BASE = 0x1000`, stack +
heap + initialized registers), then hooks **every memory write**: a
polymorphic decoder stub reveals its payload by writing the decoded
bytes somewhere — those writes are captured. Self-modifying stubs that
decode in place are caught by diffing the code region before/after.
`UC_HOOK_CODE` enforces the instruction cap (`UNICORN_MAX_INSTRUCTIONS`)
so a stub can't loop forever. Supports 32- and 64-bit x86
(`UC_MODE_32`/`UC_MODE_64`).

## The analyzer's budget and ordering rules

`DecoderAnalyzer.decode(shellcode, high_entropy, yara_matched)`:

1. **Budget**: inputs over `MAX_DECODE_BYTES` are truncated — the
   brute-force cost is bounded, a 100 MB section cannot stall a run;
2. **Isolation**: every decoder runs in its own `try` — one decoder
   raising yields "no result" for itself only, never aborts the pipeline;
3. **Economy**: Unicorn only runs when `high_entropy`, `yara_matched`,
   or the input is ≥ 64 bytes — it's the expensive decoder, so cheap
   decoders get first claim and the emulator only wakes when there is
   reason to expect self-modifying code;
4. **Honesty**: the result is the *complete* dict
   `{"math_decoder": ..., "format_decoder": ..., "unicorn_decoder": ...}`
   with `None` per failing decoder — the engine's display layer (see
   `docs/cli/stages.md`) decides readability, the pipeline never loses
   which decoder produced what.

## Extending

Inherit `BaseDecoder`, implement `decode()`, return a `DecoderResult`
(`metadata` should record the winning method/key — it lands in the
long AI report). Register the instance in `DecoderAnalyzer`'s version
dict; the engine's panels and the tests
(`tests/analysis/static/`) pick it up from there.
