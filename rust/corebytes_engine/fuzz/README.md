# Fuzz targets for the native engine

Per CLAUDE.md §5, every Rust parser that reads hostile bytes gets a
[`cargo-fuzz`](https://rust-fuzz.github.io/book/cargo-fuzz.html) target. A crash
is a **security bug**: fix the parser, then keep the crashing input as a
synthetic regression seed (never a real sample — §8).

## Targets

| Target | Entry point | What it fuzzes |
|---|---|---|
| `elf` | `corebytes_engine::elf::parse_facts` | the ELF parser (goblin) |
| `pe` | `corebytes_engine::pe::parse_facts` | the PE parser (goblin) |
| `decoders` | `decoders::math_decode` + `decoders::format_decode` | the shellcode decoders |

Each target only asserts the call **cannot panic, over-read or loop unboundedly**
on arbitrary input; the parsed facts are discarded. This is the run-time check
behind invariant 8 (a parse error must fail closed, never crash the process) and
the "no panics across the FFI boundary" rule (§6).

## Running

Needs the nightly toolchain and libFuzzer (`cargo install cargo-fuzz`). This is a
standalone package (its own `[workspace]`), so the main workspace's
`cargo build` / `clippy` / `test` never compile it.

```bash
cd rust/corebytes_engine
# Start from the committed seeds; the working corpus lands in corpus/<target>/.
cargo +nightly fuzz run elf corpus/elf seeds/elf -- -max_total_time=60
cargo +nightly fuzz run pe corpus/pe seeds/pe -- -max_total_time=60
cargo +nightly fuzz run decoders corpus/decoders seeds/decoders -- -max_total_time=60
```

The committed seeds under `seeds/<target>/` are the synthetic/benign blobs from
`tests/parity/corpus.py` — valid-ish structures that give the fuzzer a head
start. The live working corpus (`corpus/`) and all build output (`target/`,
`artifacts/`, `coverage/`) are git-ignored; nothing the fuzzer generates is
committed.
