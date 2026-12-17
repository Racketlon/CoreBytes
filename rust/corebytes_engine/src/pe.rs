//! PE parsing via `goblin` (replaces pefile).
//!
//! The Rust port of `PEFileAnalyzer.parse`. It returns the section facts the
//! Python analyser needs - name, bytes, RVA, raw offset, executable flag - plus
//! the derived facts it surfaces: the import hash (imphash), the overlay offset
//! and size, and whether an Authenticode signature is present. Everything is a
//! fact: it makes no judgement and computes no entropy (the Python layer derives
//! entropy and `is_encoded`, and the packer heuristic, from the returned facts,
//! invariant 9). `goblin` is pure, memory-safe Rust; a parse failure becomes a
//! Python error the caller treats like `pefile`'s `PEFormatError` (fail closed).

use crate::pe_ordlookup::ordinal_name;
use corebytes_schema::{PeFacts, Section};
use goblin::pe::import::SyntheticImportLookupTableEntry;
use goblin::pe::options::ParseOptions;
use goblin::pe::PE;
use std::borrow::Cow;

/// pefile's hard-coded file-alignment floor used when adjusting raw pointers.
const FILE_ALIGNMENT_FLOOR: u64 = 0x200;
/// IMAGE_SCN_MEM_EXECUTE: the section-is-executable characteristic bit.
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// Data-directory index of the Authenticode/security table (certificate table).
const SECURITY_DIRECTORY_INDEX: usize = 4;
/// Extensions pefile strips from a DLL name when building the imphash string.
const IMPHASH_STRIPPED_EXTS: [&str; 3] = ["ocx", "sys", "dll"];

// PE structural offsets (fixed by the PE/COFF ABI) used only to locate and
// neutralise the TLS data-directory entry before `goblin` parses it; see
// `strip_tls_directory`.
/// Offset of `e_lfanew` (the PE-header pointer) in the DOS header.
const DOS_LFANEW_OFFSET: usize = 0x3C;
/// Size of the COFF file header that follows the `PE\0\0` signature.
const COFF_HEADER_SIZE: usize = 20;
/// Offset of `SizeOfOptionalHeader` within the COFF file header.
const COFF_SIZEOFOPT_OFFSET: usize = 16;
/// Optional-header magic for a 32-bit (PE32) image.
const OPT_MAGIC_PE32: u16 = 0x10b;
/// Optional-header magic for a 64-bit (PE32+) image.
const OPT_MAGIC_PE32_PLUS: u16 = 0x20b;
/// Offset of the data-directory array within a PE32 optional header.
const DATA_DIR_OFFSET_PE32: usize = 96;
/// Offset of the data-directory array within a PE32+ optional header.
const DATA_DIR_OFFSET_PE32_PLUS: usize = 112;
/// Bytes per data-directory entry (a u32 RVA and a u32 size).
const DATA_DIR_ENTRY_SIZE: usize = 8;
/// Data-directory index of the TLS table.
const TLS_DIRECTORY_INDEX: usize = 9;

/// Read a little-endian `u16` at `off`, or `None` if it runs off the end.
fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

/// Read a little-endian `u32` at `off`, or `None` if it runs off the end.
fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// File offset of the 8-byte TLS data-directory entry, if `data` looks enough
/// like a PE to carry directory index 9.
///
/// Every read is bounds-checked (this helper must never panic on hostile input,
/// §6). Returns `None` when the bytes are not a PE, the optional header is too
/// short, or the TLS entry would fall outside the declared header or the file.
fn tls_directory_entry_offset(data: &[u8]) -> Option<usize> {
    let e_lfanew = read_u32_le(data, DOS_LFANEW_OFFSET)? as usize;
    // Require the "PE\0\0" signature where e_lfanew points.
    if data.get(e_lfanew..e_lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let opt_start = e_lfanew.checked_add(4)?.checked_add(COFF_HEADER_SIZE)?;
    let size_of_opt = read_u16_le(
        data,
        e_lfanew
            .checked_add(4)?
            .checked_add(COFF_SIZEOFOPT_OFFSET)?,
    )? as usize;
    let dir_off = match read_u16_le(data, opt_start)? {
        OPT_MAGIC_PE32 => DATA_DIR_OFFSET_PE32,
        OPT_MAGIC_PE32_PLUS => DATA_DIR_OFFSET_PE32_PLUS,
        _ => return None,
    };
    // NumberOfRvaAndSizes occupies the 4 bytes just before the directory array;
    // the TLS directory only exists when the count exceeds its index.
    let num_dirs = read_u32_le(data, opt_start.checked_add(dir_off)?.checked_sub(4)?)? as usize;
    if num_dirs <= TLS_DIRECTORY_INDEX {
        return None;
    }
    let entry_in_opt =
        dir_off.checked_add(TLS_DIRECTORY_INDEX.checked_mul(DATA_DIR_ENTRY_SIZE)?)?;
    // The entry must sit inside the declared optional header and the file.
    if entry_in_opt.checked_add(DATA_DIR_ENTRY_SIZE)? > size_of_opt {
        return None;
    }
    let abs = opt_start.checked_add(entry_in_opt)?;
    if abs.checked_add(DATA_DIR_ENTRY_SIZE)? > data.len() {
        return None;
    }
    Some(abs)
}

/// Return `data` with the TLS data-directory entry zeroed, if it has one.
///
/// `goblin` 0.9's TLS parser slices `bytes[offset..offset + size]` with no
/// upper bound (pe/tls.rs), so a crafted TLS entry with an over-large span
/// panics it - the crash the CI fuzzer found. CoreBytes reads no TLS facts, so
/// clearing the directory entry before parsing removes the panic path without
/// changing any fact we surface: the entry lives in the optional header, never
/// in section data, the overlay or the import table, so sections, imphash,
/// overlay and Authenticode are untouched. [`parse_facts`] keeps a
/// `catch_unwind` guard as a backstop for any *other* dependency panic.
fn strip_tls_directory(data: &[u8]) -> Cow<'_, [u8]> {
    match tls_directory_entry_offset(data) {
        // Only copy when the entry is actually set; a zero entry already means
        // "no TLS" and `goblin` skips it.
        Some(off)
            if read_u32_le(data, off) != Some(0)
                || read_u32_le(data, off.saturating_add(4)) != Some(0) =>
        {
            let mut owned = data.to_vec();
            for byte in &mut owned[off..off + DATA_DIR_ENTRY_SIZE] {
                *byte = 0;
            }
            Cow::Owned(owned)
        }
        _ => Cow::Borrowed(data),
    }
}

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
/// [`PeError::NotValid`] if `goblin` rejects the bytes *or panics on them*.
///
/// `goblin` does not merely return `Err` on hostile input: some paths panic.
/// The known one is the TLS directory parser slicing `bytes[offset..offset +
/// size]` with no upper-bound check (`goblin` pe/tls.rs), which the CI fuzzer
/// found. [`parse_facts_inner`] removes that path at source via
/// [`strip_tls_directory`]; this wrapper then adds a `catch_unwind` backstop so
/// that *any other* dependency panic still becomes [`PeError::NotValid`] rather
/// than unwinding across the FFI boundary or aborting - invariant 9 makes a
/// Rust panic a parse error that fails closed, never a crash or "clean".
pub fn parse_facts(data: &[u8]) -> Result<PeFacts, PeError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_facts_inner(data))) {
        Ok(result) => result,
        Err(_) => Err(PeError::NotValid),
    }
}

/// Parse a PE into [`PeFacts`], assuming `goblin` does not panic.
///
/// The real work; [`parse_facts`] wraps it in `catch_unwind` so a `goblin`
/// panic becomes [`PeError::NotValid`] rather than unwinding across FFI.
///
/// # Arguments
/// * `data` - the whole PE file.
///
/// # Returns
/// The parsed [`PeFacts`].
///
/// # Errors
/// [`PeError::NotValid`] if `goblin` rejects the bytes.
fn parse_facts_inner(data: &[u8]) -> Result<PeFacts, PeError> {
    // Neutralise the TLS data directory first: goblin 0.9 panics on a crafted
    // one (see strip_tls_directory), and CoreBytes reads no TLS facts, so this
    // removes the hazard without changing any surfaced fact.
    let data = strip_tls_directory(data);
    let data = data.as_ref();

    // Do not parse the Authenticode certificate blob: presence is read from the
    // data directory, and parsing it would make goblin reject an image with a
    // malformed/stripped certificate that pefile accepts - a parity break and,
    // worse, a signed-but-broken malware sample rejected as "not a PE".
    let opts = ParseOptions {
        parse_attribute_certificates: false,
        ..ParseOptions::default()
    };
    let pe = PE::parse_with_opts(data, &opts).map_err(|_| PeError::NotValid)?;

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

    let overlay = overlay(data, &pe);
    Ok(PeFacts {
        sections,
        imphash: imphash(&pe),
        overlay_offset: overlay.map(|(offset, _)| offset),
        overlay_size: overlay.map(|(_, size)| size).unwrap_or(0),
        has_authenticode: has_authenticode(&pe),
    })
}

/// Compute the imphash exactly as `pefile.get_imphash` does.
///
/// For each imported DLL (in directory order), pefile lowercases the DLL name,
/// strips an `ocx`/`sys`/`dll` extension for the string prefix, and appends
/// `"<libname>.<funcname>"` (both lowercased) per imported function - the
/// function name for a named import, or the resolved ordinal name (falling back
/// to `ord<N>`) for an ordinal import - then MD5s the comma-joined string. An
/// image with no import directory yields `""` (as pefile returns when there is
/// no `DIRECTORY_ENTRY_IMPORT`).
///
/// # Arguments
/// * `pe` - the parsed PE.
///
/// # Returns
/// The imphash hex digest, or `""` when the file imports nothing.
fn imphash(pe: &PE) -> String {
    // No import directory -> pefile has no DIRECTORY_ENTRY_IMPORT -> "".
    let Some(import_data) = pe.import_data.as_ref() else {
        return String::new();
    };

    let mut impstrs: Vec<String> = Vec::new();
    for entry in &import_data.import_data {
        // The ordlookup key is the full DLL name lowercased (with extension);
        // the imphash prefix is that name with ocx/sys/dll stripped.
        let dll_lower = entry.name.to_ascii_lowercase();
        let libname = match dll_lower.rsplit_once('.') {
            Some((base, ext)) if IMPHASH_STRIPPED_EXTS.contains(&ext) => base,
            _ => dll_lower.as_str(),
        };

        let Some(lookup_table) = entry.import_lookup_table.as_ref() else {
            // pefile falls back to the IAT here; a well-formed image has an ILT,
            // and an image without one contributes nothing resolvable.
            continue;
        };
        for ile in lookup_table.iter() {
            let funcname: String = match *ile {
                SyntheticImportLookupTableEntry::HintNameTableRVA((_, ref hint)) => {
                    hint.name.to_string()
                }
                SyntheticImportLookupTableEntry::OrdinalNumber(ordinal) => {
                    ordinal_name(&dll_lower, ordinal)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("ord{ordinal}"))
                }
            };
            // pefile skips an entry whose function name is empty.
            if funcname.is_empty() {
                continue;
            }
            impstrs.push(format!("{libname}.{funcname}").to_ascii_lowercase());
        }
    }

    format!("{:x}", md5::compute(impstrs.join(",").as_bytes()))
}

/// Report whether an Authenticode signature is present (presence only).
///
/// True when the security (certificate-table) data directory is non-empty.
/// `goblin` stores a zero/zero directory as `None`, so a present entry means a
/// non-empty one. The signature itself is not parsed or validated.
///
/// # Arguments
/// * `pe` - the parsed PE.
///
/// # Returns
/// Whether the certificate-table directory is present and non-empty.
fn has_authenticode(pe: &PE) -> bool {
    pe.header
        .optional_header
        .as_ref()
        .map(|opt| opt.data_directories.data_directories[SECURITY_DIRECTORY_INDEX].is_some())
        .unwrap_or(false)
}

/// Map an RVA to a file offset the way pefile's `get_offset_from_rva` does.
///
/// Returns the offset inside the section that contains the RVA, or the RVA
/// itself when it falls outside every section but within the file, or `None`
/// when it is past the file end.
///
/// # Arguments
/// * `pe` - the parsed PE.
/// * `rva` - the relative virtual address to map.
/// * `file_len` - the file length in bytes.
///
/// # Returns
/// The file offset, or `None` when the RVA cannot be mapped into the file.
fn rva_to_offset(pe: &PE, rva: u32, file_len: u64) -> Option<u64> {
    for section in &pe.sections {
        let va = section.virtual_address;
        let span = section.virtual_size.max(section.size_of_raw_data);
        if rva >= va && rva < va.saturating_add(span) {
            return Some(u64::from(rva - va) + u64::from(section.pointer_to_raw_data));
        }
    }
    if u64::from(rva) < file_len {
        Some(u64::from(rva))
    } else {
        None
    }
}

/// Find the overlay (appended data) exactly as `pefile` does.
///
/// pefile tracks the largest `offset + size` that still fits in the file across
/// the optional header, every section's raw data, and every data directory
/// *except* the security one (its address is a file offset, not an RVA, and its
/// certificate blob is intentionally excluded). The overlay starts at that
/// largest end when the file extends beyond it.
///
/// # Arguments
/// * `data` - the whole PE file.
/// * `pe` - the parsed PE.
///
/// # Returns
/// `Some((offset, size))` of the overlay, or `None` when there is none.
fn overlay(data: &[u8], pe: &PE) -> Option<(u64, u64)> {
    let file_len = data.len() as u64;
    // The largest end-of-data offset seen so far that still fits in the file.
    let mut largest_end: u64 = 0;
    let mut consider = |offset: u64, size: u64| {
        let end = offset.saturating_add(size);
        if largest_end < end && end <= file_len {
            largest_end = end;
        }
    };

    if pe.header.optional_header.is_some() {
        // Optional header file offset = e_lfanew + PE signature (4) + COFF (20).
        let opt_offset = u64::from(pe.header.dos_header.pe_pointer) + 4 + 20;
        consider(
            opt_offset,
            u64::from(pe.header.coff_header.size_of_optional_header),
        );
    }
    for section in &pe.sections {
        consider(
            u64::from(section.pointer_to_raw_data),
            u64::from(section.size_of_raw_data),
        );
    }
    if let Some(opt) = pe.header.optional_header.as_ref() {
        for (index, dir) in opt.data_directories.data_directories.iter().enumerate() {
            // The security directory is addressed by file offset and holds the
            // certificate; pefile excludes it from the overlay computation.
            if index == SECURITY_DIRECTORY_INDEX {
                continue;
            }
            if let Some((_, directory)) = dir {
                if let Some(offset) = rva_to_offset(pe, directory.virtual_address, file_len) {
                    consider(offset, u64::from(directory.size));
                }
            }
        }
    }

    if file_len > largest_end {
        Some((largest_end, file_len - largest_end))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A minimal PE32 whose TLS data directory points at a TLS structure with a
    // start/end span far larger than the file. goblin's TLS parser slices
    // bytes[offset..offset + size] with no upper bound, so parsing it *raw*
    // panics - the crash the CI fuzzer found. Kept as a synthetic seed
    // (fuzz/seeds/pe), reused here so the regression is deterministic.
    const TLS_OVERFLOW_PE: &[u8] = include_bytes!("../fuzz/seeds/pe/tls_overflow");

    #[test]
    #[should_panic]
    fn raw_goblin_panics_on_the_tls_overflow_seed() {
        // Proves the seed genuinely triggers goblin's unchecked TLS slice (not
        // some earlier Err), which is what strip_tls_directory defends against.
        // If goblin ever fixes the bug this test fails - a signal the TLS strip
        // (and the catch_unwind backstop) may then be removed.
        let opts = ParseOptions {
            parse_attribute_certificates: false,
            ..ParseOptions::default()
        };
        let _ = PE::parse_with_opts(TLS_OVERFLOW_PE, &opts);
    }

    #[test]
    fn tls_overflow_seed_parses_without_panic() {
        // With the directory neutralised the otherwise-valid PE parses cleanly:
        // no panic, no crash. (The 8 zeroed bytes are in the optional header,
        // so no surfaced fact changes.)
        assert!(parse_facts(TLS_OVERFLOW_PE).is_ok());
    }

    #[test]
    fn strip_tls_directory_zeroes_a_set_entry() {
        let off = tls_directory_entry_offset(TLS_OVERFLOW_PE)
            .expect("the seed has a TLS directory entry");
        // Raw bytes carry a non-zero TLS directory; after stripping it is zero.
        assert!(read_u32_le(TLS_OVERFLOW_PE, off) != Some(0));
        let stripped = strip_tls_directory(TLS_OVERFLOW_PE);
        assert_eq!(read_u32_le(&stripped, off), Some(0));
        assert_eq!(read_u32_le(&stripped, off + 4), Some(0));
    }

    #[test]
    fn strip_tls_directory_leaves_non_pe_bytes_borrowed() {
        // No PE, nothing to strip: the input is returned untouched (borrowed).
        assert!(matches!(strip_tls_directory(b"not a pe"), Cow::Borrowed(_)));
        assert!(matches!(strip_tls_directory(b""), Cow::Borrowed(_)));
    }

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

    #[test]
    fn ordinal_table_resolves_known_entries() {
        // The imphash ordinal resolution is vendored from pefile's ordlookup.
        assert_eq!(ordinal_name("ws2_32.dll", 1), Some("accept"));
        assert_eq!(ordinal_name("ws2_32.dll", 3), Some("closesocket"));
        assert_eq!(ordinal_name("oleaut32.dll", 2), Some("SysAllocString"));
        // Unknown DLL or unknown ordinal falls through to None (caller uses
        // the `ord<N>` fallback, as pefile does).
        assert_eq!(ordinal_name("kernel32.dll", 1), None);
        assert_eq!(ordinal_name("ws2_32.dll", 60000), None);
    }
}
