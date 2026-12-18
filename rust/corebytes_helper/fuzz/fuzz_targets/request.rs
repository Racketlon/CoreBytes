#![no_main]
//! Fuzz the helper IPC pipeline (`corebytes_helper::handle`) on arbitrary bytes.
//!
//! The helper is the privileged component (CLAUDE.md invariant 11); its front
//! door parses and validates untrusted bytes off a local socket. `handle` must
//! return a well-formed response on *any* input - never panic, over-read or loop
//! unboundedly (§5). A crash here is a security bug: fix the parser/validator,
//! then keep the crashing input as a synthetic regression seed.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The response is intentionally discarded; we only assert the whole
    // size-bound -> parse -> validate -> dispatch pipeline cannot panic.
    let _ = corebytes_helper::handle(data);
});
