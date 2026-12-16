#![forbid(unsafe_code)]
//! The CoreBytes native analysis engine, exposed to Python through PyO3.
//!
//! This crate is where parsing of hostile bytes will live (ELF/PE parsers,
//! entropy, strings/IoC, YARA-X). It returns parsed *facts* only; it never
//! computes a verdict, picks a policy or sets a trusted marker (CLAUDE.md
//! invariant 9). Every `#[pyfunction]` returns `PyResult` and maps errors to a
//! Python exception rather than panicking across the FFI boundary (§6).
//!
//! Beyond version/schema introspection (used by the Python loader to verify the
//! boundary and fail closed on a mismatch), the ported analysers live here:
//! [`shannon_entropy`], [`detect_os_format`] and [`ioc::IocScanner`].

mod detect_os;
mod entropy;
mod ioc;

use corebytes_schema::{EngineInfo, SCHEMA_VERSION};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

/// The engine crate version, taken from Cargo at compile time.
const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Return the fact-schema version this build speaks (CLAUDE.md §3.2).
///
/// # Returns
/// The [`SCHEMA_VERSION`] constant the Python loader checks against.
#[pyfunction]
fn schema_version() -> u32 {
    SCHEMA_VERSION
}

/// Return the engine crate version string.
///
/// # Returns
/// The `corebytes_engine` Cargo package version (e.g. `"0.1.0"`).
#[pyfunction]
fn engine_version() -> &'static str {
    ENGINE_VERSION
}

/// Return engine info as a plain dict for the Python side.
///
/// # Arguments
/// * `py` - the active Python token, supplied by PyO3.
///
/// # Returns
/// A dict `{"schema_version": int, "engine_version": str}`.
///
/// # Errors
/// Returns a `PyErr` if the dict cannot be populated (allocation failure).
#[pyfunction]
fn info(py: Python<'_>) -> PyResult<Py<PyDict>> {
    let payload = EngineInfo::new(ENGINE_VERSION);
    let dict = PyDict::new(py);
    dict.set_item("schema_version", payload.schema_version)?;
    dict.set_item("engine_version", payload.engine_version)?;
    Ok(dict.into())
}

/// Compute the Shannon entropy of a bytes object, in bits per byte.
///
/// The Rust port of `Entropy.calculate_shannon_entropy`; it returns the same
/// value as the Python reference on the parity corpus (CLAUDE.md §3.2). This is
/// a leaf computation (a float), not an analyser fact set, so it is returned as
/// a plain float; it never computes a verdict or a marker (invariant 9).
///
/// # Arguments
/// * `data` - a Python `bytes` object to measure.
///
/// # Returns
/// Entropy in `[0.0, 8.0]`; `0.0` for empty input.
#[pyfunction]
fn shannon_entropy(data: &Bound<'_, PyBytes>) -> f64 {
    entropy::shannon_entropy_bits(data.as_bytes())
}

/// Describe a file header from its magic bytes.
///
/// The Rust port of `DetectOS._detect_format_python`; it returns the same
/// description as the Python reference on the parity corpus (CLAUDE.md §3.2).
/// Byte-only and decision-free: the keyword-to-OS mapping and the
/// shell-script-by-suffix fallback stay in Python (invariant 9).
///
/// # Arguments
/// * `data` - a Python `bytes` object holding the file header.
///
/// # Returns
/// A description string (ELF/PE/Mach-O/shell-script label, or `"Unknown
/// binary"`).
#[pyfunction]
fn detect_os_format(data: &Bound<'_, PyBytes>) -> &'static str {
    detect_os::detect_format(data.as_bytes())
}

/// The `corebytes_engine` Python module definition.
///
/// # Arguments
/// * `m` - the module being initialised, supplied by PyO3.
///
/// # Returns
/// `Ok(())` once the functions and constants are registered.
///
/// # Errors
/// Returns a `PyErr` if a function or attribute cannot be registered.
#[pymodule]
fn corebytes_engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("SCHEMA_VERSION", SCHEMA_VERSION)?;
    m.add_function(wrap_pyfunction!(schema_version, m)?)?;
    m.add_function(wrap_pyfunction!(engine_version, m)?)?;
    m.add_function(wrap_pyfunction!(info, m)?)?;
    m.add_function(wrap_pyfunction!(shannon_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(detect_os_format, m)?)?;
    m.add_class::<ioc::IocScanner>()?;
    Ok(())
}
