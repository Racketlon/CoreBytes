#![forbid(unsafe_code)]
//! Versioned fact types shared between the CoreBytes Rust engine and the Python
//! application.
//!
//! The Rust engine returns parsed *facts*, never a verdict or a policy
//! (CLAUDE.md invariant 9). Every payload the engine hands back to Python
//! carries [`SCHEMA_VERSION`]; the Python side compares it against the version
//! it was built for and treats any mismatch as a parse error, failing closed
//! (invariant 8) rather than trusting facts of an unknown shape.

use serde::{Deserialize, Serialize};

pub mod helper;

/// The version of the fact schema this build speaks.
///
/// Bump this whenever any fact type in this crate changes shape. The Python
/// loader pins the same number; a mismatch is a parse error, never "clean".
pub const SCHEMA_VERSION: u32 = 1;

/// A static description of the native engine.
///
/// This is the smallest possible fact payload. It exists so Phase 0 of the
/// refactor can prove the Python <-> Rust boundary end to end before any real
/// analyser is ported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfo {
    /// The schema version this payload was built with; see [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The `corebytes_engine` crate version (its Cargo package version).
    pub engine_version: String,
}

impl EngineInfo {
    /// Build an [`EngineInfo`] stamped with the current [`SCHEMA_VERSION`].
    ///
    /// # Arguments
    /// * `engine_version` - the engine crate version string.
    ///
    /// # Returns
    /// An [`EngineInfo`] carrying the current schema version and the given
    /// engine version.
    pub fn new(engine_version: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            engine_version: engine_version.into(),
        }
    }
}

/// One `sockaddr_in` candidate found in a payload.
///
/// Mirrors the dict the Python IoC extractor emits per socket structure, field
/// for field, so the two agree on the parity corpus. These are *facts* (an
/// IP/port pair and where it was found), never a judgement that the host is
/// malicious (invariant 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketStructure {
    /// The dotted-quad IPv4 address (as `socket.inet_ntoa` renders it).
    pub ip: String,
    /// The TCP/UDP port (network byte order, decoded).
    pub port: u16,
    /// The byte offset of the structure, as a `0x…` string (Python `hex()`).
    pub offset: String,
    /// The raw structure bytes, lowercase hex (Python `bytes.hex()`).
    pub raw: String,
}

/// The full set of Indicators of Compromise extracted from one buffer.
///
/// Field-for-field the shape of the Python `IOCResult` dataclass; the Python
/// layer builds an `IOCResult` straight from this. Every list is sorted and
/// de-duplicated exactly as the Python reference sorts it, except
/// `socket_structures`, which keeps discovery order to match the reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocFacts {
    /// C2 IPv4 addresses from socket structures.
    pub ips: Vec<String>,
    /// HTTP/HTTPS (and `www.`) URLs from printable strings.
    pub urls: Vec<String>,
    /// Domain names from printable strings.
    pub domains: Vec<String>,
    /// TCP/UDP ports from socket structures.
    pub ports: Vec<u16>,
    /// Raw `sockaddr_in` entries, in discovery order.
    pub socket_structures: Vec<SocketStructure>,
    /// DLL filenames referenced by the payload.
    pub dlls: Vec<String>,
    /// API / syscall function names (Windows + Linux).
    pub apis: Vec<String>,
    /// File paths (Windows + Linux).
    pub file_paths: Vec<String>,
    /// Command-line invocations.
    pub commands: Vec<String>,
}

/// One section (or LOAD-segment fallback) parsed from an ELF or PE file.
///
/// Mirrors the structural fields of the Python `SectionInfo` used by both the
/// ELF and PE analysers. Entropy and the `is_encoded` flag are *not* here: the
/// Python layer derives them from `data` (via the entropy engine) so the
/// threshold stays in Python (invariant 9).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    /// Section name (e.g. `.text`), or `[segment N]` for a LOAD-segment fallback.
    pub name: String,
    /// The section/segment bytes (read from the file, clamped to its bounds).
    pub data: Vec<u8>,
    /// Virtual address (ELF) or RVA (PE) the section/segment loads at.
    pub virtual_address: u64,
    /// File offset the section/segment data begins at.
    pub raw_offset: u64,
    /// Whether the section/segment is executable.
    pub is_executable: bool,
}

/// The structural facts parsed from an ELF file.
///
/// Field-for-field the inputs the Python `ELFAnalyzer` needs to build its
/// `SectionInfo` map, imports and libraries. `sections` is in section-header
/// order; `load_segments` is the stripped-binary fallback (used by Python only
/// when `sections` is empty), each entry pre-named `[segment N]` by the
/// program-header index.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfFacts {
    /// Dynamic-symbol names (non-empty), in symbol-table order.
    pub imports: Vec<String>,
    /// Linked shared libraries (DT_NEEDED), in order.
    pub libraries: Vec<String>,
    /// Sections, in section-header order.
    pub sections: Vec<Section>,
    /// LOAD segments, the fallback when there are no sections.
    pub load_segments: Vec<Section>,
}

/// The structural facts parsed from a PE file.
///
/// Sections (in section-table order) plus the derived facts the Python
/// `PEFileAnalyzer` surfaces. The engine returns facts only; interpretation (the
/// packer heuristic, any verdict use) stays in Python (invariant 9).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFacts {
    /// Sections, in section-table order.
    pub sections: Vec<Section>,
    /// The import hash (imphash), matching pefile's `get_imphash`; `""` when the
    /// file has no import directory.
    pub imphash: String,
    /// File offset where appended overlay data begins, if any (matching
    /// pefile's `get_overlay_data_start_offset`).
    pub overlay_offset: Option<u64>,
    /// Number of overlay bytes (file length minus `overlay_offset`); `0` when
    /// there is no overlay.
    pub overlay_size: u64,
    /// Whether an Authenticode signature is present (the security data
    /// directory is non-empty). Presence only - the signature is not validated.
    pub has_authenticode: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_info_carries_current_schema_version() {
        let info = EngineInfo::new("9.9.9");
        assert_eq!(info.schema_version, SCHEMA_VERSION);
        assert_eq!(info.engine_version, "9.9.9");
    }
}
