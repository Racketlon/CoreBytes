#![no_main]
//! Fuzz the ELF parser (`elf::parse_facts`) on arbitrary bytes.
//!
//! It must return `Ok`/`Err` on any input, never panic or crash (CLAUDE.md §5,
//! "no panics across the FFI boundary"). A crash here is a security bug: fix the
//! parser, then keep the crashing input as a synthetic regression seed.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The return is intentionally discarded; we only assert the call cannot
    // panic, over-read or loop unboundedly on hostile input.
    let _ = corebytes_engine::elf::parse_facts(data);
});
