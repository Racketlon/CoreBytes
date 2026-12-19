//! Magic-byte format detection.
//!
//! Classifies a file header by its leading magic bytes - the same first step
//! `DetectOS` uses in Python to route a sample to the PE or ELF analyser. This
//! is deliberately byte-only: it returns a human-readable description and makes
//! no decision. The Python layer keeps the keyword-to-OS mapping and the
//! shell-script-by-suffix fallback, so a filename never reaches this code.

/// Return a short description of a file header from its magic bytes.
///
/// Mirrors `DetectOS._detect_format_python` exactly so the two agree on the
/// parity corpus. Only the leading bytes are inspected; a buffer shorter than a
/// signature simply fails to match. The shell-script-by-suffix case is handled
/// in Python because it depends on the filename, not the bytes.
///
/// # Arguments
/// * `data` - the file header (the caller passes the first bytes of the file).
///
/// # Returns
/// A `'static` description string: an ELF/PE/Mach-O/shell-script label, or
/// `"Unknown binary"` when nothing matches.
pub fn detect_format(data: &[u8]) -> &'static str {
    if data.starts_with(b"\x7fELF") {
        // ELF byte 4 (EI_CLASS) is 2 for 64-bit; anything else (including a
        // header too short to contain it) is reported 32-bit, as Python does.
        return if data.get(4) == Some(&0x02) {
            "ELF 64-bit Linux executable"
        } else {
            "ELF 32-bit Linux executable"
        };
    }
    if data.starts_with(b"MZ") {
        return "Windows PE executable";
    }
    // Both little-endian Mach-O magics (64-bit CFFAEDFE, 32-bit CEFAEDFE), the
    // only two the Python reference checks.
    if data.starts_with(b"\xcf\xfa\xed\xfe") || data.starts_with(b"\xce\xfa\xed\xfe") {
        return "Mach-O executable";
    }
    if data.starts_with(b"#!") {
        return "Linux shell script";
    }
    "Unknown binary"
}

#[cfg(test)]
mod tests {
    use super::detect_format;

    #[test]
    fn elf_64_bit() {
        assert_eq!(
            detect_format(b"\x7fELF\x02\x01\x01\x00"),
            "ELF 64-bit Linux executable"
        );
    }

    #[test]
    fn elf_32_bit() {
        assert_eq!(
            detect_format(b"\x7fELF\x01\x01\x01\x00"),
            "ELF 32-bit Linux executable"
        );
    }

    #[test]
    fn elf_header_too_short_for_class_is_32_bit() {
        // Exactly the 4 magic bytes: Python's data[4:5] is empty -> "32-bit".
        assert_eq!(detect_format(b"\x7fELF"), "ELF 32-bit Linux executable");
    }

    #[test]
    fn windows_pe() {
        assert_eq!(detect_format(b"MZ\x90\x00"), "Windows PE executable");
    }

    #[test]
    fn mach_o_both_magics() {
        assert_eq!(detect_format(b"\xcf\xfa\xed\xfe...."), "Mach-O executable");
        assert_eq!(detect_format(b"\xce\xfa\xed\xfe...."), "Mach-O executable");
    }

    #[test]
    fn shebang_script() {
        assert_eq!(detect_format(b"#!/bin/sh\n"), "Linux shell script");
    }

    #[test]
    fn unknown_and_empty() {
        assert_eq!(detect_format(b"RANDOMDATA"), "Unknown binary");
        assert_eq!(detect_format(b""), "Unknown binary");
    }
}
