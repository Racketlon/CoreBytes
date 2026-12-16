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
