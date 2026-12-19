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
//! [`shannon_entropy`], [`detect_os_format`], [`ioc::IocScanner`],
//! [`parse_elf`], [`parse_pe`], [`yara::YaraScanner`] and the
//! [`decoders`] (math and format).

// The modules that parse hostile bytes are `pub` so the `fuzz/` crate (and any
// future in-process consumer) can call their pure entry points directly; the
// rest stay private to the crate. Exposing them widens no capability - they
// still only return facts (invariant 9).
pub mod decoders;
mod detect_os;
pub mod elf;
mod entropy;
mod ioc;
pub mod pe;
mod pe_ordlookup;
mod yara;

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

/// Parse an ELF file into a facts dict for the Python `ELFAnalyzer`.
///
/// The Rust port of `ELFAnalyzer.parse` (via `goblin`); it returns the same
/// imports, libraries, sections and LOAD-segment fallback the LIEF path
/// produces on the parity corpus (CLAUDE.md §3.2). Facts only - no entropy, no
/// verdict, no marker (invariant 9); Python derives entropy and `is_encoded`
/// from each section's `data`.
///
/// # Arguments
/// * `py` - the active Python token.
/// * `data` - the whole ELF file as `bytes`.
///
/// # Returns
/// A dict `{imports, libraries, sections, load_segments}`; each section/segment
/// is `{name, data, virtual_address, raw_offset, is_executable}`.
///
/// # Errors
/// `ValueError("Not a valid ELF file")` if `goblin` rejects the bytes, or
/// `ValueError("Big-endian ELF not supported")` for a big-endian ELF (fail
/// closed, invariant 8).
#[pyfunction]
fn parse_elf(py: Python<'_>, data: &Bound<'_, PyBytes>) -> PyResult<Py<PyDict>> {
    let facts = elf::parse_facts(data.as_bytes()).map_err(|e| match e {
        elf::ElfError::NotValid => pyo3::exceptions::PyValueError::new_err("Not a valid ELF file"),
        elf::ElfError::BigEndian => {
            pyo3::exceptions::PyValueError::new_err("Big-endian ELF not supported")
        }
    })?;
    elf_facts_to_pydict(py, &facts)
}

/// Build a section/segment list as Python dicts (shared by ELF and PE).
///
/// # Arguments
/// * `py` - the active Python token.
/// * `sections` - the parsed sections or segments.
///
/// # Returns
/// A list of `{name, data, virtual_address, raw_offset, is_executable}` dicts.
///
/// # Errors
/// `PyErr` if the list cannot be built.
fn sections_to_pylist(
    py: Python<'_>,
    sections: &[corebytes_schema::Section],
) -> PyResult<Py<pyo3::types::PyList>> {
    let list = pyo3::types::PyList::empty(py);
    for section in sections {
        let entry = PyDict::new(py);
        entry.set_item("name", &section.name)?;
        entry.set_item("data", PyBytes::new(py, &section.data))?;
        entry.set_item("virtual_address", section.virtual_address)?;
        entry.set_item("raw_offset", section.raw_offset)?;
        entry.set_item("is_executable", section.is_executable)?;
        list.append(entry)?;
    }
    Ok(list.into())
}

/// Convert [`corebytes_schema::ElfFacts`] to the Python facts dict.
///
/// # Arguments
/// * `py` - the active Python token.
/// * `facts` - the parsed ELF facts.
///
/// # Returns
/// A dict `{imports, libraries, sections, load_segments}`.
///
/// # Errors
/// `PyErr` if the dict cannot be populated.
fn elf_facts_to_pydict(py: Python<'_>, facts: &corebytes_schema::ElfFacts) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("imports", facts.imports.clone())?;
    dict.set_item("libraries", facts.libraries.clone())?;
    dict.set_item("sections", sections_to_pylist(py, &facts.sections)?)?;
    dict.set_item(
        "load_segments",
        sections_to_pylist(py, &facts.load_segments)?,
    )?;
    Ok(dict.into())
}

/// Parse a PE file into a facts dict for the Python `PEFileAnalyzer`.
///
/// The Rust port of `PEFileAnalyzer.parse` (via `goblin`); it returns the same
/// section map the pefile path produces on the parity corpus (CLAUDE.md §3.2),
/// plus the derived facts the analyser surfaces (imphash, overlay, Authenticode
/// presence). Facts only - no entropy, no verdict, no marker (invariant 9);
/// Python derives entropy, `is_encoded` and the packer heuristic from them.
///
/// # Arguments
/// * `py` - the active Python token.
/// * `data` - the whole PE file as `bytes`.
///
/// # Returns
/// A dict `{sections, imphash, overlay_offset, overlay_size, has_authenticode}`;
/// each section is `{name, data, virtual_address, raw_offset, is_executable}`.
/// `overlay_offset` is `None` when there is no overlay.
///
/// # Errors
/// `ValueError("Not a valid PE file")` if `goblin` rejects the bytes (the Python
/// wrapper re-raises this as `pefile.PEFormatError` to match the reference).
#[pyfunction]
fn parse_pe(py: Python<'_>, data: &Bound<'_, PyBytes>) -> PyResult<Py<PyDict>> {
    let facts = pe::parse_facts(data.as_bytes()).map_err(|e| match e {
        pe::PeError::NotValid => pyo3::exceptions::PyValueError::new_err("Not a valid PE file"),
    })?;
    let dict = PyDict::new(py);
    dict.set_item("sections", sections_to_pylist(py, &facts.sections)?)?;
    dict.set_item("imphash", &facts.imphash)?;
    dict.set_item("overlay_offset", facts.overlay_offset)?;
    dict.set_item("overlay_size", facts.overlay_size)?;
    dict.set_item("has_authenticode", facts.has_authenticode)?;
    Ok(dict.into())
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
    m.add_function(wrap_pyfunction!(parse_elf, m)?)?;
    m.add_function(wrap_pyfunction!(parse_pe, m)?)?;
    m.add_function(wrap_pyfunction!(decoders::math_decode_py, m)?)?;
    m.add_function(wrap_pyfunction!(decoders::format_decode_py, m)?)?;
    m.add_class::<ioc::IocScanner>()?;
    m.add_class::<yara::YaraScanner>()?;
    Ok(())
}
