//! ELF parsing via `goblin` (replaces LIEF).
//!
//! The Rust port of `ELFAnalyzer.parse`. It returns the structural facts the
//! Python analyser needs - dynamic-symbol imports, linked libraries, sections
//! and the LOAD-segment fallback - as [`ElfFacts`]. It makes no judgement and
//! computes no entropy: the Python layer derives entropy and the `is_encoded`
//! flag from each section's `data` (invariant 9). `goblin` is pure, memory-safe
//! Rust, so a malformed ELF cannot read out of bounds.
//!
//! Two parse tiers, so a real-but-malformed ELF is still analysed instead of
//! erroring out (which would, upstream, discard the YARA verdict that already
//! ran). The strict tier is `goblin`'s all-or-nothing [`Elf::parse`], used on
//! well-formed files - this is what the parity corpus pins. When it fails (real
//! malware routinely zeroes section headers or corrupts the symbol/note tables,
//! which `goblin` rejects outright but LIEF tolerates), a best-effort tier
//! re-parses the header, program headers and section headers independently,
//! swallowing a failure in any one table (§3.2 parity with LIEF, §8 hardening).
//! Only a header that is not an ELF at all, or a big-endian ELF (the decoders
//! are little-endian only), is still an error the caller fails closed on.

use corebytes_schema::{ElfFacts, Section};
use goblin::container::Ctx;
use goblin::elf::program_header::{ProgramHeader, PF_X, PT_LOAD};
use goblin::elf::section_header::{SectionHeader, SHF_EXECINSTR};
use goblin::elf::Elf;
use goblin::strtab::Strtab;

/// `e_ident` index of the data-encoding byte (EI_DATA).
const EI_DATA: usize = 5;
/// EI_DATA value for a little-endian (LSB) ELF (ELFDATA2LSB).
const ELFDATA2LSB: u8 = 1;

/// Why an ELF could not be turned into facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// `goblin` could not parse the bytes as an ELF.
    NotValid,
    /// A big-endian ELF; the decoders only support little-endian.
    BigEndian,
}

/// Read a *section*'s bytes the way LIEF exposes `Section::content`.
///
/// LIEF returns `file[sh_offset .. sh_offset+sh_size]` only when that whole
/// range lies within the file; if the declared size would run past the end it
/// returns an *empty* span rather than a partial slice (an all-or-nothing read),
/// and it does not special-case `SHT_NOBITS`. Mirror that exactly so the bytes -
/// and the entropy Python computes from them - match, including on malformed
/// headers: a `.bss`/`.tbss` (NOBITS) section whose `sh_size` extends past EOF
/// yields empty on both sides instead of a truncated tail. This differs from
/// [`segment_bytes`], because LIEF treats the two kinds of content differently
/// (CLAUDE.md §3.2 fact parity).
fn section_bytes(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    // Checked arithmetic: a crafted header can set offset/size near u64::MAX.
    let end = match offset.checked_add(size) {
        Some(end) if end <= data.len() as u64 => end,
        // Overflow, or the range runs past EOF -> LIEF returns nothing.
        _ => return Vec::new(),
    };
    data[offset as usize..end as usize].to_vec()
}

/// Read a *segment*'s bytes the way LIEF exposes `Segment::content`.
///
/// Unlike a section, LIEF *truncates* a segment to the stream: if `p_offset` is
/// within the file but `p_offset + p_filesz` runs past the end, it logs "content
/// will be truncated with the stream size" and returns the partial tail
/// `file[p_offset .. EOF]`; only an offset at or past EOF yields empty. A real
/// stripped payload whose final `PT_LOAD` declares more file bytes than exist
/// hits this, so the LOAD-segment fallback must truncate (not empty) to match
/// LIEF (CLAUDE.md §3.2 fact parity).
fn segment_bytes(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    if offset >= data.len() as u64 {
        return Vec::new();
    }
    let start = offset as usize;
    // saturating: a crafted p_filesz near u64::MAX just clamps to EOF.
    let end = start.saturating_add(size as usize).min(data.len());
    data[start..end].to_vec()
}

/// Build the section and LOAD-segment lists from parsed headers.
///
/// Shared by both parse tiers so the mapping (names, clamped bytes, virtual
/// address, raw offset, executable flag, segment naming) is identical whatever
/// produced the headers. The `shstrtab` supplies section names; a missing or
/// corrupt one just yields empty names.
///
/// # Arguments
/// * `section_headers` - the parsed section headers, in order.
/// * `shstrtab` - the section-header string table (may be empty).
/// * `program_headers` - the parsed program headers, in order.
/// * `data` - the whole ELF file, for the clamped byte reads.
///
/// # Returns
/// `(sections, load_segments)`, each in header order; `load_segments` keeps
/// only `PT_LOAD` entries, named by program-header index as LIEF names them.
fn sections_and_segments(
    section_headers: &[SectionHeader],
    shstrtab: &Strtab,
    program_headers: &[ProgramHeader],
    data: &[u8],
) -> (Vec<Section>, Vec<Section>) {
    // Every section, in section-header order (including the null section and
    // the string tables, as LIEF reports them).
    let sections = section_headers
        .iter()
        .map(|sh| Section {
            name: shstrtab.get_at(sh.sh_name).unwrap_or("").to_string(),
            data: section_bytes(data, sh.sh_offset, sh.sh_size),
            virtual_address: sh.sh_addr,
            raw_offset: sh.sh_offset,
            is_executable: sh.sh_flags & u64::from(SHF_EXECINSTR) != 0,
        })
        .collect();

    // LOAD-segment fallback, named by the program-header index (as the Python
    // reference names them), used by Python only when there are no sections.
    let load_segments = program_headers
        .iter()
        .enumerate()
        .filter(|(_, ph)| ph.p_type == PT_LOAD)
        .map(|(idx, ph)| Section {
            name: format!("[segment {idx}]"),
            data: segment_bytes(data, ph.p_offset, ph.p_filesz),
            virtual_address: ph.p_vaddr,
            raw_offset: ph.p_offset,
            is_executable: ph.p_flags & PF_X != 0,
        })
        .collect();

    (sections, load_segments)
}

/// Build full facts from a strictly-parsed [`Elf`] (the happy path).
///
/// Only reached when `goblin` fully parsed the file, so the dynamic symbol and
/// library tables are trustworthy and included. This is the exact behaviour the
/// parity corpus pins.
///
/// # Arguments
/// * `elf` - the fully parsed ELF.
/// * `data` - the whole ELF file.
///
/// # Returns
/// The complete [`ElfFacts`], imports and libraries included.
fn facts_from_elf(elf: &Elf, data: &[u8]) -> ElfFacts {
    // Imports: every non-empty dynamic-symbol name, in table order. The null
    // symbol (name "") is skipped, exactly as the Python reference skips it.
    let imports = elf
        .dynsyms
        .iter()
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string())
        .collect();

    // Linked libraries from DT_NEEDED, in order.
    let libraries = elf.libraries.iter().map(|lib| lib.to_string()).collect();

    let (sections, load_segments) = sections_and_segments(
        &elf.section_headers,
        &elf.shdr_strtab,
        &elf.program_headers,
        data,
    );

    ElfFacts {
        imports,
        libraries,
        sections,
        load_segments,
    }
}

/// Best-effort parse for an ELF `goblin`'s strict [`Elf::parse`] rejected.
///
/// Parses the header, then the program and section headers independently, so a
/// corrupt table (a stripped section header, a bogus `e_shoff`, a malformed
/// symbol/note section) empties only that table instead of failing the whole
/// file - mirroring LIEF, which the parity reference uses. Imports and libraries
/// are deliberately left empty here: the strict parse usually died on exactly
/// the dynamic/symbol tables, and the stripped static binaries this path handles
/// carry none anyway; the sections/segments the decoder pipeline needs are what
/// we recover.
///
/// # Arguments
/// * `data` - the whole ELF file.
///
/// # Returns
/// The recovered [`ElfFacts`] (no imports/libraries).
///
/// # Errors
/// [`ElfError::NotValid`] if the ELF header itself is unreadable,
/// [`ElfError::BigEndian`] for a big-endian ELF (little-endian only, as the
/// strict path).
fn parse_facts_tolerant(data: &[u8]) -> Result<ElfFacts, ElfError> {
    let header = Elf::parse_header(data).map_err(|_| ElfError::NotValid)?;
    // Reject big-endian the same as the strict path: the decoders are
    // little-endian only. EI_DATA is a single ident byte, so it is readable
    // even when the rest of the file is too corrupt for a full parse.
    if header.e_ident[EI_DATA] != ELFDATA2LSB {
        return Err(ElfError::BigEndian);
    }
    let container = header.container().map_err(|_| ElfError::NotValid)?;
    let endian = header.endianness().map_err(|_| ElfError::NotValid)?;
    let ctx = Ctx::new(container, endian);

    // Each table is parsed on its own; `goblin` bounds every read against
    // `data`, so an out-of-range offset or count returns an error we turn into
    // an empty table rather than a panic or an out-of-bounds read.
    let program_headers =
        ProgramHeader::parse(data, header.e_phoff as usize, header.e_phnum as usize, ctx)
            .unwrap_or_default();
    let section_headers =
        SectionHeader::parse(data, header.e_shoff as usize, header.e_shnum as usize, ctx)
            .unwrap_or_default();

    // Section-header string table, best effort; a missing/corrupt one leaves
    // section names empty rather than failing.
    let shstrtab = section_headers
        .get(header.e_shstrndx as usize)
        .and_then(|sh| Strtab::parse(data, sh.sh_offset as usize, sh.sh_size as usize, 0x0).ok())
        .unwrap_or_else(|| Strtab::new(&[], 0x0));

    let (sections, load_segments) =
        sections_and_segments(&section_headers, &shstrtab, &program_headers, data);

    Ok(ElfFacts {
        imports: Vec::new(),
        libraries: Vec::new(),
        sections,
        load_segments,
    })
}

/// Parse an ELF into [`ElfFacts`].
///
/// Tries the strict [`Elf::parse`] first (full facts, parity-pinned); on failure
/// falls back to [`parse_facts_tolerant`] so a malformed-but-real ELF is still
/// turned into sections/segments instead of erroring out.
///
/// # Arguments
/// * `data` - the whole ELF file.
///
/// # Returns
/// The parsed [`ElfFacts`].
///
/// # Errors
/// [`ElfError::NotValid`] if even the tolerant tier cannot read an ELF header,
/// [`ElfError::BigEndian`] for a big-endian ELF.
pub fn parse_facts(data: &[u8]) -> Result<ElfFacts, ElfError> {
    match Elf::parse(data) {
        Ok(elf) => {
            if !elf.little_endian {
                return Err(ElfError::BigEndian);
            }
            Ok(facts_from_elf(&elf, data))
        }
        // Strict parse failed - stripped section headers or a corrupt
        // sub-table. Recover what we can instead of failing closed on the
        // whole file (which upstream would turn into a lost YARA verdict).
        Err(_) => parse_facts_tolerant(data),
    }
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
    fn section_bytes_are_all_or_nothing() {
        let data = b"ABCDEFGH";
        assert_eq!(section_bytes(data, 0, 4), b"ABCD"); // within -> full slice
        assert_eq!(section_bytes(data, 4, 4), b"EFGH"); // exactly to EOF -> full
                                                        // Like LIEF Section::content: a range past EOF yields empty, not a tail.
        assert_eq!(section_bytes(data, 4, 100), b""); // size past EOF -> empty
        assert_eq!(section_bytes(data, 8, 4), b""); // offset at EOF -> empty
        assert_eq!(section_bytes(data, 99, 4), b""); // offset past EOF -> empty
        assert_eq!(section_bytes(data, u64::MAX, 4), b""); // overflow -> empty
        assert_eq!(section_bytes(data, 0, 0), b""); // zero size -> empty
    }

    #[test]
    fn segment_bytes_truncate_to_eof() {
        let data = b"ABCDEFGH";
        assert_eq!(segment_bytes(data, 0, 4), b"ABCD"); // within -> full slice
                                                        // Like LIEF Segment::content: a size past EOF truncates to the tail.
        assert_eq!(segment_bytes(data, 4, 100), b"EFGH"); // size past EOF -> tail
        assert_eq!(segment_bytes(data, 8, 4), b""); // offset at EOF -> empty
        assert_eq!(segment_bytes(data, 99, 4), b""); // offset past EOF -> empty
        assert_eq!(segment_bytes(data, u64::MAX, 4), b""); // huge offset -> empty
        assert_eq!(segment_bytes(data, 0, 0), b""); // zero size -> empty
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

    /// Build a minimal 64-bit little-endian ET_EXEC ELF with exactly one
    /// executable `PT_LOAD` program header, and the given `e_shoff`/`e_shnum`.
    /// Pointing `e_shoff` past the end with `e_shnum` > 0 is how a stripped /
    /// malformed malware ELF makes `goblin`'s strict parse fail.
    fn minimal_le_elf(e_shoff: u64, e_shnum: u16) -> Vec<u8> {
        let mut b = vec![0u8; 120]; // 64-byte header + one 56-byte phdr
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // EI_CLASS = ELFCLASS64
        b[5] = ELFDATA2LSB; // EI_DATA = little-endian
        b[6] = 1; // EI_VERSION
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        b[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // e_machine = x86-64
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[24..32].copy_from_slice(&0x400000u64.to_le_bytes()); // e_entry
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[40..48].copy_from_slice(&e_shoff.to_le_bytes()); // e_shoff
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        b[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        b[60..62].copy_from_slice(&e_shnum.to_le_bytes()); // e_shnum
                                                           // Program header at offset 64: one executable PT_LOAD.
        let p = 64;
        b[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // p_flags = R|X
        b[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        b[p + 16..p + 24].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
        b[p + 24..p + 32].copy_from_slice(&0x400000u64.to_le_bytes()); // p_paddr
        b[p + 32..p + 40].copy_from_slice(&120u64.to_le_bytes()); // p_filesz
        b[p + 40..p + 48].copy_from_slice(&120u64.to_le_bytes()); // p_memsz
        b[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        b
    }

    #[test]
    fn strict_failure_falls_back_to_segments() {
        // e_shoff points past EOF with e_shnum = 1, so goblin's strict parse
        // fails reading the section headers...
        let bytes = minimal_le_elf(0x9000, 1);
        assert!(
            Elf::parse(&bytes).is_err(),
            "strict parse should reject the bogus section-header offset"
        );
        // ...but the tolerant tier still recovers the LOAD segment, exactly as
        // LIEF would, instead of erroring the whole file.
        let facts = parse_facts(&bytes).expect("tolerant parse should succeed");
        assert!(facts.sections.is_empty());
        assert_eq!(facts.load_segments.len(), 1);
        assert!(facts.load_segments[0].is_executable);
        assert_eq!(facts.load_segments[0].raw_offset, 0);
        // The degraded path does not reconstruct the dynamic tables.
        assert!(facts.imports.is_empty());
        assert!(facts.libraries.is_empty());
    }

    #[test]
    fn tolerant_extracts_load_segment_directly() {
        // No section headers at all (e_shoff = 0, e_shnum = 0): the tolerant
        // extractor yields the LOAD segment and no sections.
        let bytes = minimal_le_elf(0, 0);
        let facts = parse_facts_tolerant(&bytes).expect("header is well formed");
        assert!(facts.sections.is_empty());
        assert_eq!(facts.load_segments.len(), 1);
        assert_eq!(facts.load_segments[0].name, "[segment 0]");
        assert!(facts.load_segments[0].is_executable);
    }

    #[test]
    fn tolerant_rejects_big_endian() {
        // A big-endian header is still an error, even on the tolerant path.
        let mut bytes = minimal_le_elf(0, 0);
        bytes[EI_DATA] = 2; // EI_DATA = MSB
        assert_eq!(parse_facts_tolerant(&bytes), Err(ElfError::BigEndian));
    }
}
