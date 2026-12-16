//! IoC extraction over decoded payload bytes.
//!
//! The Rust port of `IOCExtractor`. It scans raw bytes for `sockaddr_in`
//! structures (C2 IP/port pairs), pulls printable strings the `strings` way,
//! and filters those strings with the regex patterns the Python config owns -
//! the patterns are passed in at construction, never hard-coded here
//! (CLAUDE.md §6, invariant 7). It returns [`IocFacts`] only; it makes no
//! judgement and sets no marker (invariant 9). The regex engine is linear-time,
//! so a hostile buffer cannot trigger catastrophic backtracking.
//!
//! The analysis lives in the plain [`IocEngine`] (unit-tested without a Python
//! interpreter); [`IocScanner`] is the thin PyO3 wrapper the module exports.

use corebytes_schema::{IocFacts, SocketStructure};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use regex::bytes::Regex as BytesRegex;
use regex::{Regex, RegexBuilder};
use std::collections::BTreeSet;

/// Printable ASCII range used by the `strings` scan and the impostor test.
const PRINTABLE: std::ops::RangeInclusive<u8> = 0x20..=0x7E;

/// Compile a UTF-8 regex with optional case folding (mirrors `re.IGNORECASE`).
fn compile(pattern: &str, ignore_case: bool) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .build()
}

/// Keep only the ASCII bytes of a slice, as a `String`.
///
/// Matches Python's `bytes.decode("ascii", errors="ignore")`: any byte >= 0x80
/// is dropped. Matched spans here are ASCII by construction, so nothing is
/// usually dropped; the filter only guards against a stray high byte.
fn ascii_ignore(bytes: &[u8]) -> String {
    bytes
        .iter()
        .filter(|&&b| b < 0x80)
        .map(|&b| b as char)
        .collect()
}

/// Lowercase hex of a byte slice (Python `bytes.hex()`).
fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0x0F) as u32, 16).unwrap());
    }
    s
}

/// Reject IPs that are never real C2 servers (mirror `_is_valid_ip`).
///
/// Excludes 0/127/255-leading, multicast (>=224), x86-64 REX prefixes
/// (0x40-0x4F) and the common 0x0F opcode prefix - all machine-code artefacts
/// rather than addresses.
fn is_valid_ip(ip: &[u8]) -> bool {
    if ip.len() != 4 {
        return false;
    }
    let first = ip[0];
    if first == 0 || first == 127 || first == 255 || first >= 224 {
        return false;
    }
    if (0x40..=0x4F).contains(&first) {
        return false;
    }
    if first == 0x0F {
        return false;
    }
    true
}

/// Recognise an AF_INET shape that is really ASCII text (mirror
/// `_is_ascii_impostor`): four printable IP bytes plus a low ASCII-range port.
fn is_ascii_impostor(ip: &[u8], port: u16) -> bool {
    if !ip.iter().all(|b| PRINTABLE.contains(b)) {
        return false;
    }
    port > 0 && port < 128
}

/// The compiled IoC analysis core: regexes built once from the Python config.
///
/// This is pure Rust (no Python types), so it is unit-tested directly. It holds
/// every pattern the Python extractor compiles, with the same case-sensitivity
/// per pattern, so one instance can scan many buffers without recompiling.
pub struct IocEngine {
    url: Regex,
    domain: Regex,
    dll: Regex,
    api_windows: Regex,
    api_linux: Regex,
    file_windows: BytesRegex,
    file_linux: BytesRegex,
    commands: Vec<Regex>,
    excluded_domains: Vec<String>,
    min_string_length: usize,
}

impl IocEngine {
    /// Build an engine from the Python config patterns.
    ///
    /// Case folding matches the Python reference exactly: domain, dll and the
    /// command patterns are case-insensitive; url, the api patterns and the
    /// file-path patterns are case-sensitive.
    ///
    /// # Arguments
    /// * all pattern strings and the excluded-suffix list, straight from
    ///   `config/configs.py`; `min_string_length` is `IOC_MIN_STRING_LENGTH`.
    ///
    /// # Returns
    /// A ready [`IocEngine`].
    ///
    /// # Errors
    /// `regex::Error` if any pattern fails to compile.
    #[allow(clippy::too_many_arguments)]
    pub fn from_patterns(
        url: &str,
        domain: &str,
        dll: &str,
        api_windows: &str,
        api_linux: &str,
        file_windows: &str,
        file_linux: &str,
        commands: &[String],
        excluded_domains: &[String],
        min_string_length: usize,
    ) -> Result<Self, regex::Error> {
        let command_res = commands
            .iter()
            .map(|p| compile(p, true))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            url: compile(url, false)?,
            domain: compile(domain, true)?,
            dll: compile(dll, true)?,
            api_windows: compile(api_windows, false)?,
            api_linux: compile(api_linux, false)?,
            file_windows: BytesRegex::new(file_windows)?,
            file_linux: BytesRegex::new(file_linux)?,
            commands: command_res,
            excluded_domains: excluded_domains.iter().map(|s| s.to_lowercase()).collect(),
            min_string_length,
        })
    }

    /// Compute [`IocFacts`] for a buffer (mirror `IOCExtractor.extract`).
    ///
    /// # Arguments
    /// * `data` - the decoded payload bytes.
    /// * `structural` - whether to scan for socket structures.
    ///
    /// # Returns
    /// The extracted [`IocFacts`]; all-empty for empty input.
    pub fn extract_facts(&self, data: &[u8], structural: bool) -> IocFacts {
        if data.is_empty() {
            return IocFacts::default();
        }
        let socket_structures = if structural {
            self.find_socket_structures(data)
        } else {
            Vec::new()
        };
        let strings = self.extract_printable_strings(data);

        // ips/ports are the sorted unique values from the socket structures;
        // the structures themselves keep discovery order (matches the reference).
        let ips: BTreeSet<String> = socket_structures.iter().map(|s| s.ip.clone()).collect();
        let ports: BTreeSet<u16> = socket_structures.iter().map(|s| s.port).collect();

        IocFacts {
            ips: ips.into_iter().collect(),
            urls: self.filter_matches(&strings, &self.url),
            domains: self.filter_domains(&strings),
            ports: ports.into_iter().collect(),
            socket_structures,
            dlls: self.filter_matches(&strings, &self.dll),
            apis: self.filter_apis(&strings),
            file_paths: self.filter_file_paths(data),
            commands: self.filter_commands(&strings),
        }
    }

    /// Scan for AF_INET `sockaddr_in` structures (mirror
    /// `_find_socket_structures`), checking both the forward layout and the
    /// backward two-`push` layout.
    fn find_socket_structures(&self, data: &[u8]) -> Vec<SocketStructure> {
        let mut found = Vec::new();
        let n = data.len();
        // Python iterates range(max(0, n - 3)); i stops at n - 4, so a 2-byte
        // port slice at i+2..i+4 is always in bounds.
        let upper = n.saturating_sub(3);
        for i in 0..upper {
            if data[i] != 0x02 || data[i + 1] != 0x00 {
                continue;
            }

            // Forward: port+IP right after AF_INET. inet_ntoa needs 4 IP bytes,
            // so the Python try/except only appends when i+8 <= n.
            if i + 8 <= n {
                let port = u16::from_be_bytes([data[i + 2], data[i + 3]]);
                let ip = &data[i + 4..i + 8];
                if is_valid_ip(ip) && port > 0 && port < 65535 && !is_ascii_impostor(ip, port) {
                    found.push(SocketStructure {
                        ip: format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                        port,
                        offset: format!("{:#x}", i),
                        raw: hex_lower(&data[i..i + 8]),
                    });
                }
            }

            // Backward: IP before AF_INET (two consecutive `push imm32`). The
            // AF_INET sits at the second byte of the second push, whose 0x68
            // opcode is at i-1; the IP is the first push's immediate (i-5..i-1).
            if i < 6 || data[i - 1] != 0x68 {
                continue;
            }
            let port = u16::from_be_bytes([data[i + 2], data[i + 3]]);
            let ip = &data[i - 5..i - 1];
            if is_valid_ip(ip) && port > 0 && port < 65535 && !is_ascii_impostor(ip, port) {
                found.push(SocketStructure {
                    ip: format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                    port,
                    offset: format!("{:#x}", i - 6),
                    raw: hex_lower(&data[i - 6..i + 3]),
                });
            }
        }
        found
    }

    /// Extract maximal runs of printable ASCII of at least `min_string_length`
    /// bytes (the `strings` algorithm; mirror `_extract_printable_strings`).
    fn extract_printable_strings(&self, data: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let mut run: Vec<u8> = Vec::new();
        for &b in data {
            if PRINTABLE.contains(&b) {
                run.push(b);
            } else {
                if run.len() >= self.min_string_length {
                    out.push(ascii_ignore(&run));
                }
                run.clear();
            }
        }
        if run.len() >= self.min_string_length {
            out.push(ascii_ignore(&run));
        }
        out
    }

    /// Collect every match of one regex across all strings, sorted and unique.
    fn filter_matches(&self, strings: &[String], re: &Regex) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for s in strings {
            for m in re.find_iter(s) {
                set.insert(m.as_str().to_string());
            }
        }
        set.into_iter().collect()
    }

    /// Domains, skipping strings that end in an excluded suffix (e.g. `.dll`).
    fn filter_domains(&self, strings: &[String]) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for s in strings {
            let lower = s.to_lowercase();
            if self.excluded_domains.iter().any(|e| lower.ends_with(e)) {
                continue;
            }
            for m in self.domain.find_iter(s) {
                set.insert(m.as_str().to_string());
            }
        }
        set.into_iter().collect()
    }

    /// API/syscall names: Windows patterns first, then Linux (mirror
    /// `_filter_apis`); the sorted set makes the order irrelevant.
    fn filter_apis(&self, strings: &[String]) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for s in strings {
            for m in self.api_windows.find_iter(s) {
                set.insert(m.as_str().to_string());
            }
            for m in self.api_linux.find_iter(s) {
                set.insert(m.as_str().to_string());
            }
        }
        set.into_iter().collect()
    }

    /// File paths from the raw bytes (Windows then Linux byte regexes).
    fn filter_file_paths(&self, data: &[u8]) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for m in self.file_windows.find_iter(data) {
            set.insert(ascii_ignore(m.as_bytes()));
        }
        for m in self.file_linux.find_iter(data) {
            set.insert(ascii_ignore(m.as_bytes()));
        }
        set.into_iter().collect()
    }

    /// Command invocations: a string matching any command pattern is added once,
    /// with trailing dots stripped (mirror `_filter_commands`).
    fn filter_commands(&self, strings: &[String]) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for s in strings {
            for re in &self.commands {
                if re.is_match(s) {
                    set.insert(s.trim_end_matches('.').to_string());
                    break;
                }
            }
        }
        set.into_iter().collect()
    }
}

/// The PyO3 wrapper around [`IocEngine`], exported as `IocScanner`.
#[pyclass]
pub struct IocScanner {
    inner: IocEngine,
}

#[pymethods]
impl IocScanner {
    /// Build a scanner from the Python config patterns.
    ///
    /// # Errors
    /// `PyErr` (`ValueError`) if any pattern fails to compile.
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        url, domain, dll, api_windows, api_linux, file_windows, file_linux,
        commands, excluded_domains, min_string_length,
    ))]
    fn new(
        url: &str,
        domain: &str,
        dll: &str,
        api_windows: &str,
        api_linux: &str,
        file_windows: &str,
        file_linux: &str,
        commands: Vec<String>,
        excluded_domains: Vec<String>,
        min_string_length: usize,
    ) -> PyResult<Self> {
        let inner = IocEngine::from_patterns(
            url,
            domain,
            dll,
            api_windows,
            api_linux,
            file_windows,
            file_linux,
            &commands,
            &excluded_domains,
            min_string_length,
        )
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Extract every IoC from one buffer, as a plain dict for Python.
    ///
    /// # Arguments
    /// * `py` - the active Python token.
    /// * `data` - the decoded payload bytes.
    /// * `structural` - scan for socket structures (false for raw sections).
    ///
    /// # Returns
    /// A dict with the nine `IOCResult` fields.
    ///
    /// # Errors
    /// `PyErr` only if building the dict fails (allocation).
    fn extract(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyBytes>,
        structural: bool,
    ) -> PyResult<Py<PyDict>> {
        let facts = self.inner.extract_facts(data.as_bytes(), structural);
        facts_to_pydict(py, &facts)
    }
}

/// Convert [`IocFacts`] to the Python dict the extractor returns.
///
/// # Arguments
/// * `py` - the active Python token.
/// * `facts` - the extracted facts.
///
/// # Returns
/// A dict with the nine `IOCResult` fields; `socket_structures` is a list of
/// `{ip, port, offset, raw}` dicts.
///
/// # Errors
/// `PyErr` if the dict cannot be populated.
fn facts_to_pydict(py: Python<'_>, facts: &IocFacts) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("ips", facts.ips.clone())?;
    dict.set_item("urls", facts.urls.clone())?;
    dict.set_item("domains", facts.domains.clone())?;
    dict.set_item("ports", facts.ports.clone())?;
    let structures = PyList::empty(py);
    for s in &facts.socket_structures {
        let entry = PyDict::new(py);
        entry.set_item("ip", &s.ip)?;
        entry.set_item("port", s.port)?;
        entry.set_item("offset", &s.offset)?;
        entry.set_item("raw", &s.raw)?;
        structures.append(entry)?;
    }
    dict.set_item("socket_structures", structures)?;
    dict.set_item("dlls", facts.dlls.clone())?;
    dict.set_item("apis", facts.apis.clone())?;
    dict.set_item("file_paths", facts.file_paths.clone())?;
    dict.set_item("commands", facts.commands.clone())?;
    Ok(dict.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An engine built from representative production config patterns.
    fn engine() -> IocEngine {
        IocEngine::from_patterns(
            r#"[a-zA-Z][a-zA-Z0-9+.\-]{0,31}://[^\s<>"]+|www\.[^\s<>"]+"#,
            r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b",
            r"[A-Za-z][A-Za-z0-9_]*\.dll\b",
            r"(?:Create|Open|Virtual|Write|Load)[A-Za-z][A-Za-z0-9]{2,}(?:A|W|Ex|ExA|ExW)?\b",
            r"(?:exe|set|get|ch|send)[A-Za-z][A-Za-z0-9]{2,}\b",
            r"[A-Za-z]:\\[\\A-Za-z0-9_\-\.\~\\]{3,}",
            r"/[A-Za-z0-9_\-\.\~]{3,}(?:/[A-Za-z0-9_\-\.\~]{1,})*",
            &[
                r"^cmd(\.exe)?(\s|$)".to_string(),
                r"^/bin/(ba)?sh(\s|$)".to_string(),
            ],
            &[".dll".to_string(), ".exe".to_string()],
            4,
        )
        .expect("patterns compile")
    }

    #[test]
    fn empty_input_is_all_empty() {
        assert_eq!(engine().extract_facts(b"", true), IocFacts::default());
    }

    #[test]
    fn forward_socket_structure() {
        // AF_INET, port 4444 (0x115c), IP 203.0.113.5 (TEST-NET-3, valid).
        let data = b"\x02\x00\x11\x5c\xcb\x00\x71\x05";
        let facts = engine().extract_facts(data, true);
        assert_eq!(facts.ips, vec!["203.0.113.5"]);
        assert_eq!(facts.ports, vec![4444]);
        assert_eq!(facts.socket_structures.len(), 1);
        assert_eq!(facts.socket_structures[0].offset, "0x0");
        assert_eq!(facts.socket_structures[0].raw, "0200115ccb007105");
    }

    #[test]
    fn structural_false_skips_sockets() {
        let data = b"\x02\x00\x11\x5c\xcb\x00\x71\x05";
        assert!(engine().extract_facts(data, false).ips.is_empty());
    }

    #[test]
    fn strings_filters_urls_dlls_apis() {
        let data = b"\x00http://example.test/a\x00KERNEL32.dll\x00CreateFileW\x00";
        let facts = engine().extract_facts(data, false);
        assert_eq!(facts.urls, vec!["http://example.test/a"]);
        assert_eq!(facts.dlls, vec!["KERNEL32.dll"]);
        assert_eq!(facts.apis, vec!["CreateFileW"]);
    }

    #[test]
    fn excluded_suffix_not_a_domain() {
        // "kernel32.dll" ends in an excluded suffix, so it is never a domain.
        let data = b"\x00kernel32.dll\x00";
        assert!(engine().extract_facts(data, false).domains.is_empty());
    }
}
