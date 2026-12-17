#![no_main]
//! Fuzz the shellcode decoders on arbitrary bytes.
//!
//! Both the single-byte math brute force and the text-format detection must
//! terminate without panicking on any input (CLAUDE.md §5). The threshold
//! mirrors the Python config default; the exact value does not matter for
//! crash-finding.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = corebytes_engine::decoders::math_decode(data, 0.4);
    let _ = corebytes_engine::decoders::format_decode(data);
});
