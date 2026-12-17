#![no_main]
//! Fuzz the PE parser (`pe::parse_facts`) on arbitrary bytes.
//!
//! It must return `Ok`/`Err` on any input, never panic or crash (CLAUDE.md §5).
//! A crash here is a security bug: fix the parser, then keep the crashing input
//! as a synthetic regression seed.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = corebytes_engine::pe::parse_facts(data);
});
