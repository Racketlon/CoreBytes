//! PE parsing via `goblin` (replaces pefile).
//!
//! The Rust port of `PEFileAnalyzer.parse`. It returns the section facts the
//! Python analyser needs - name, bytes, RVA, raw offset, executable flag - as
//! [`PeFacts`]. It makes no judgement and computes no entropy: the Python layer
//! derives entropy and the `is_encoded` flag from each section's `data`
//! (invariant 9). `goblin` is pure, memory-safe Rust; a parse failure becomes a
//! Python error the caller treats like `pefile`'s `PEFormatError` (fail closed).

use corebytes_schema::{PeFacts, Section};
use goblin::pe::PE;

/// pefile's hard-coded file-alignment floor used when adjusting raw pointers.
const FILE_ALIGNMENT_FLOOR: u64 = 0x200;
/// IMAGE_SCN_MEM_EXECUTE: the section-is-executable characteristic bit.
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// Why a PE could not be turned into facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    /// `goblin` could not parse the bytes as a PE.
    NotValid,
}

/// Read `size` bytes from `offset`, clamped to the file.
///
/// Matches `pefile`'s `get_data`, which returns
/// `file[PointerToRawData_adj .. +SizeOfRawData]` with the slice clamped to the
/// file length (empty when the offset is past the end).
fn clamped(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    let start = offset as usize;
    if start >= data.len() {
        return Vec::new();
    }
    let end = start.saturating_add(size as usize).min(data.len());
    data[start..end].to_vec()
}

/// Adjust a raw pointer the way `pefile.adjust_FileAlignment` does.
///
/// When `FileAlignment >= 0x200`, `pefile` rounds the raw pointer *down* to a
/// multiple of the hard-coded 0x200 before reading section data; below 0x200 it
/// leaves the pointer untouched. Reproducing this keeps the section bytes - and
/// therefore the entropy - identical to the `pefile` path.
fn adjust_raw_pointer(pointer: u64, file_alignment: u64) -> u64 {
    if file_alignment < FILE_ALIGNMENT_FLOOR {
        pointer
    } else {
        (pointer / FILE_ALIGNMENT_FLOOR) * FILE_ALIGNMENT_FLOOR
    }
}

/// Decode a PE section name like `pefile` does.
///
/// `pefile` reads the raw 8-byte name field, decodes it UTF-8 with replacement,
/// then strips leading/trailing NULs. This mirrors that exactly (it does not
/// resolve the COFF `/offset` long-name form, which PE images do not use).
fn section_name(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).trim_matches('\0').to_string()
}

/// Parse a PE into [`PeFacts`].
///
/// # Arguments
/// * `data` - the whole PE file.
///
/// # Returns
/// The parsed [`PeFacts`].
///
/// # Errors
/// [`PeError::NotValid`] if `goblin` rejects the bytes.
pub fn parse_facts(data: &[u8]) -> Result<PeFacts, PeError> {
    let pe = PE::parse(data).map_err(|_| PeError::NotValid)?;

    // pefile adjusts the raw pointer by FileAlignment (hard floor 0x200); grab
    // the alignment from the optional header, defaulting to the floor (a no-op
    // for the already-aligned pointers real images use).
    let file_alignment = pe
        .header
        .optional_header
        .map(|opt| u64::from(opt.windows_fields.file_alignment))
        .unwrap_or(FILE_ALIGNMENT_FLOOR);

    let sections: Vec<Section> = pe
        .sections
        .iter()
        .map(|section| {
            let raw_pointer = u64::from(section.pointer_to_raw_data);
            let adjusted = adjust_raw_pointer(raw_pointer, file_alignment);
            Section {
                name: section_name(&section.name),
                data: clamped(data, adjusted, u64::from(section.size_of_raw_data)),
                virtual_address: u64::from(section.virtual_address),
                // raw_offset is the *unadjusted* PointerToRawData, as the Python
                // reference records it (only get_data uses the adjusted value).
                raw_offset: raw_pointer,
                is_executable: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            }
        })
        .collect();

    Ok(PeFacts { sections })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_not_valid() {
        assert_eq!(parse_facts(b"not a pe"), Err(PeError::NotValid));
        assert_eq!(parse_facts(b""), Err(PeError::NotValid));
        // "MZ" alone, with no PE header, is still not a parseable PE.
        assert_eq!(parse_facts(b"MZ\x00\x00"), Err(PeError::NotValid));
    }

    #[test]
    fn raw_pointer_adjustment() {
        // >= 0x200 rounds down to a 0x200 multiple; < 0x200 is untouched.
        assert_eq!(adjust_raw_pointer(0x400, 0x200), 0x400);
        assert_eq!(adjust_raw_pointer(0x5ff, 0x200), 0x400);
        assert_eq!(adjust_raw_pointer(0x1ff, 0x40), 0x1ff);
    }

    #[test]
    fn name_decoding_strips_nuls() {
        assert_eq!(section_name(b".text\x00\x00\x00"), ".text");
        assert_eq!(section_name(b"\x00\x00\x00\x00\x00\x00\x00\x00"), "");
    }

    #[test]
    fn clamped_reads_are_bounded() {
        let data = b"ABCDEFGH";
        assert_eq!(clamped(data, 0, 4), b"ABCD");
        assert_eq!(clamped(data, 4, 100), b"EFGH");
        assert_eq!(clamped(data, 8, 4), b"");
    }
}
