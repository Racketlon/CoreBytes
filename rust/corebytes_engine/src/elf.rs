//! ELF parsing via `goblin` (replaces LIEF).
//!
//! The Rust port of `ELFAnalyzer.parse`. It returns the structural facts the
//! Python analyser needs - dynamic-symbol imports, linked libraries, sections
//! and the LOAD-segment fallback - as [`ElfFacts`]. It makes no judgement and
//! computes no entropy: the Python layer derives entropy and the `is_encoded`
//! flag from each section's `data` (invariant 9). `goblin` is pure, memory-safe
//! Rust, so a malformed ELF cannot read out of bounds; a parse failure becomes a
//! Python error that the caller treats as "not a valid ELF" (fail closed).

use corebytes_schema::{ElfFacts, ElfSection};
use goblin::elf::program_header::{PF_X, PT_LOAD};
use goblin::elf::section_header::SHF_EXECINSTR;
use goblin::elf::Elf;

/// Why an ELF could not be turned into facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// `goblin` could not parse the bytes as an ELF.
    NotValid,
    /// A big-endian ELF; the decoders only support little-endian.
    BigEndian,
}

/// Read `size` bytes from `offset`, clamped to the file (mirror LIEF content).
///
/// LIEF returns a section's bytes as `file[sh_offset .. sh_offset+sh_size]`
/// clamped to the file's length (empty when the offset is past the end), with
/// no special case for `SHT_NOBITS`. This reproduces that exactly so the bytes
/// - and therefore the entropy Python computes from them - match.
fn clamped(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    let start = offset as usize;
    if start >= data.len() {
        return Vec::new();
    }
    let end = start.saturating_add(size as usize).min(data.len());
    data[start..end].to_vec()
}

/// Parse an ELF into [`ElfFacts`].
///
/// # Arguments
/// * `data` - the whole ELF file.
///
/// # Returns
/// The parsed [`ElfFacts`].
///
/// # Errors
/// [`ElfError::NotValid`] if `goblin` rejects the bytes, [`ElfError::BigEndian`]
/// for a big-endian ELF.
pub fn parse_facts(data: &[u8]) -> Result<ElfFacts, ElfError> {
    let elf = Elf::parse(data).map_err(|_| ElfError::NotValid)?;
    if !elf.little_endian {
        return Err(ElfError::BigEndian);
    }

    // Imports: every non-empty dynamic-symbol name, in table order. The null
    // symbol (name "") is skipped, exactly as the Python reference skips it.
    let imports: Vec<String> = elf
        .dynsyms
        .iter()
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string())
        .collect();

    // Linked libraries from DT_NEEDED, in order.
    let libraries: Vec<String> = elf.libraries.iter().map(|lib| lib.to_string()).collect();

    // Every section, in section-header order (including the null section and
    // the string tables, as LIEF reports them).
    let sections: Vec<ElfSection> = elf
        .section_headers
        .iter()
        .map(|sh| ElfSection {
            name: elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string(),
            data: clamped(data, sh.sh_offset, sh.sh_size),
            virtual_address: sh.sh_addr,
            raw_offset: sh.sh_offset,
            is_executable: sh.sh_flags & u64::from(SHF_EXECINSTR) != 0,
        })
        .collect();

    // LOAD-segment fallback, named by the program-header index (as the Python
    // reference names them), used by Python only when there are no sections.
    let load_segments: Vec<ElfSection> = elf
        .program_headers
        .iter()
        .enumerate()
        .filter(|(_, ph)| ph.p_type == PT_LOAD)
        .map(|(idx, ph)| ElfSection {
            name: format!("[segment {idx}]"),
            data: clamped(data, ph.p_offset, ph.p_filesz),
            virtual_address: ph.p_vaddr,
            raw_offset: ph.p_offset,
            is_executable: ph.p_flags & PF_X != 0,
        })
        .collect();

    Ok(ElfFacts {
        imports,
        libraries,
        sections,
        load_segments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_not_valid() {
        assert_eq!(parse_facts(b"not an elf at all"), Err(ElfError::NotValid));
        assert_eq!(parse_facts(b""), Err(ElfError::NotValid));
    }

    #[test]
    fn clamped_reads_are_bounded() {
        let data = b"ABCDEFGH";
        assert_eq!(clamped(data, 0, 4), b"ABCD");
        assert_eq!(clamped(data, 4, 100), b"EFGH"); // size past EOF -> truncated
        assert_eq!(clamped(data, 8, 4), b""); // offset at EOF -> empty
        assert_eq!(clamped(data, 99, 4), b""); // offset past EOF -> empty
        assert_eq!(clamped(data, 0, 0), b""); // zero size -> empty
    }

    #[test]
    fn big_endian_is_rejected() {
        // Minimal ELF identity with EI_DATA = 2 (MSB). goblin parses the ident
        // enough to class it big-endian; if it rejects outright that is also a
        // non-little-endian failure, so accept either error here.
        let mut ident = [0u8; 64];
        ident[..4].copy_from_slice(b"\x7fELF");
        ident[4] = 2; // EI_CLASS = 64-bit
        ident[5] = 2; // EI_DATA = MSB (big-endian)
        ident[6] = 1; // EI_VERSION
        let err = parse_facts(&ident).unwrap_err();
        assert!(matches!(err, ElfError::BigEndian | ElfError::NotValid));
    }
}
