//! YARA matching via `yara-x` (replaces yara-python).
//!
//! Compiles the rule sources the Python `YaraAnalyzer` discovers (one namespace
//! per file) into a single rule set, then scans bytes and returns, per matching
//! rule, the identifiers of the patterns that matched - the same shape the
//! yara-python path returns (`{rule: ["$a", ...]}`). It computes no verdict and
//! sets no marker: the `__yara_verdict__` marker and the threat level stay in
//! Python (invariants 5, 9).
//!
//! Fail closed *per rule* (CLAUDE.md §2.8): a source that will not compile is
//! skipped and recorded, never fatal, so one bad rule pack cannot disable the
//! scanner. `yara-x` keeps compiling after a per-source error and includes only
//! the rules that built, which gives this for free.

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use yara_x::{Compiler, Rules, Scanner};

/// A compiled YARA rule set plus the sources that were skipped.
///
/// Holds the immutable [`Rules`]; a fresh [`Scanner`] is made per scan (cheap),
/// which avoids a self-referential scanner/rules lifetime in the Python class.
pub struct CompiledRules {
    /// The compiled rules (only the sources that built successfully).
    rules: Rules,
    /// `(namespace, first error line)` for each source that did not compile.
    skipped: Vec<(String, String)>,
}

/// Keep only the first line of a compiler error, for a compact `skipped` record.
///
/// # Arguments
/// * `message` - the full error text.
///
/// # Returns
/// The first line, owned.
fn first_line(message: &str) -> String {
    message.lines().next().unwrap_or("").to_string()
}

impl CompiledRules {
    /// Compile `(namespace, source)` pairs into one rule set, skipping bad ones.
    ///
    /// Each source is added under its own namespace, so two files that define a
    /// rule of the same name do not collide. A source that fails to compile is
    /// recorded in [`CompiledRules::skipped`] and left out; the rest still build.
    ///
    /// # Arguments
    /// * `sources` - `(namespace, source text)` for every rule file.
    ///
    /// # Returns
    /// The compiled [`CompiledRules`].
    pub fn compile(sources: &[(String, String)]) -> Self {
        let mut compiler = Compiler::new();
        let mut skipped = Vec::new();
        for (namespace, source) in sources {
            compiler.new_namespace(namespace);
            if let Err(err) = compiler.add_source(source.as_str()) {
                // yara-x keeps the compiler usable after a per-source error and
                // excludes only the failed source, so later rules still build.
                skipped.push((namespace.clone(), first_line(&err.to_string())));
            }
        }
        CompiledRules {
            rules: compiler.build(),
            skipped,
        }
    }

    /// The `(namespace, error)` pairs for sources that did not compile.
    ///
    /// # Returns
    /// A slice of the skipped records.
    pub fn skipped(&self) -> &[(String, String)] {
        &self.skipped
    }

    /// Scan `data`, returning each matching rule and the patterns that matched.
    ///
    /// Mirrors the yara-python path: for every matching rule, the identifiers
    /// (`$a`, `$b`, ...) of the patterns that actually matched, in the order the
    /// engine yields them. A rule with no matching patterns (matched purely on a
    /// condition that references none) still appears, with an empty list.
    ///
    /// # Arguments
    /// * `data` - the bytes to scan.
    ///
    /// # Returns
    /// `(rule identifier, [matched pattern identifiers])` per matching rule.
    ///
    /// # Errors
    /// The scan error text if `yara-x` fails to scan the input.
    pub fn scan(&self, data: &[u8]) -> Result<Vec<(String, Vec<String>)>, String> {
        let mut scanner = Scanner::new(&self.rules);
        let results = scanner.scan(data).map_err(|e| e.to_string())?;
        let mut matched = Vec::new();
        for rule in results.matching_rules() {
            let patterns: Vec<String> = rule
                .patterns()
                .filter(|pattern| pattern.matches().next().is_some())
                .map(|pattern| pattern.identifier().to_string())
                .collect();
            matched.push((rule.identifier().to_string(), patterns));
        }
        Ok(matched)
    }
}

/// The PyO3 wrapper around [`CompiledRules`], exported as `YaraScanner`.
///
/// Built once from the discovered rule sources (the Python analyser caches the
/// instance per process) and reused for every scan.
#[pyclass]
pub struct YaraScanner {
    inner: CompiledRules,
}

#[pymethods]
impl YaraScanner {
    /// Compile a scanner from `(namespace, source)` pairs.
    ///
    /// Mirrors the Python analyser's discovery: one namespace per rule file.
    /// Sources that do not compile are skipped (see [`YaraScanner::skipped`]),
    /// never fatal.
    ///
    /// # Arguments
    /// * `sources` - `(namespace, source text)` for each rule file.
    ///
    /// # Returns
    /// A ready scanner over the rules that compiled.
    #[new]
    fn new(sources: Vec<(String, String)>) -> Self {
        Self {
            inner: CompiledRules::compile(&sources),
        }
    }

    /// Scan `data`, returning matched rule -> matched pattern identifiers.
    ///
    /// The same shape the yara-python path returns (`{rule: ["$a", ...]}`).
    /// Duplicate rule identifiers (a rule name reused across namespaces that all
    /// match) collapse to the last, exactly as the Python dict does.
    ///
    /// # Arguments
    /// * `py` - the active Python token.
    /// * `data` - the bytes to scan.
    ///
    /// # Returns
    /// A dict mapping each matching rule to its matched pattern identifiers.
    ///
    /// # Errors
    /// `RuntimeError` if `yara-x` fails to scan the input.
    fn scan(&self, py: Python<'_>, data: &Bound<'_, PyBytes>) -> PyResult<Py<PyDict>> {
        let matched = self
            .inner
            .scan(data.as_bytes())
            .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
        let dict = PyDict::new(py);
        for (rule, patterns) in matched {
            dict.set_item(rule, patterns)?;
        }
        Ok(dict.into())
    }

    /// The `(namespace, error)` pairs for rule sources that did not compile.
    ///
    /// # Returns
    /// A list of `(namespace, first error line)` tuples.
    fn skipped(&self) -> Vec<(String, String)> {
        self.inner.skipped().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEMO_RULES: &str = r#"
rule demo_hit {
    strings:
        $a = "MALWARE_MARKER"
        $b = { DE AD BE EF }
        $c = /ab[0-9]+cd/
    condition:
        any of them
}
rule miss_rule {
    strings:
        $z = "NEVER_PRESENT_12345"
    condition:
        $z
}
"#;

    #[test]
    fn compiles_and_matches_expected_patterns() {
        let compiled = CompiledRules::compile(&[("demo".to_string(), DEMO_RULES.to_string())]);
        assert!(compiled.skipped().is_empty());

        let data = b"xx MALWARE_MARKER yy \xde\xad\xbe\xef zz ab123cd end";
        let matched = compiled.scan(data).expect("scan");
        // Only demo_hit matches; miss_rule's string is absent.
        assert_eq!(matched.len(), 1);
        let (rule, mut patterns) = matched.into_iter().next().unwrap();
        assert_eq!(rule, "demo_hit");
        patterns.sort();
        assert_eq!(patterns, vec!["$a", "$b", "$c"]);
    }

    #[test]
    fn no_match_yields_empty() {
        let compiled = CompiledRules::compile(&[("demo".to_string(), DEMO_RULES.to_string())]);
        let matched = compiled.scan(b"nothing to see here").expect("scan");
        assert!(matched.is_empty());
    }

    #[test]
    fn a_bad_source_is_skipped_not_fatal() {
        let compiled = CompiledRules::compile(&[
            ("good".to_string(), DEMO_RULES.to_string()),
            (
                "bad".to_string(),
                "rule broken { condition: $undefined }".to_string(),
            ),
        ]);
        assert_eq!(compiled.skipped().len(), 1);
        assert_eq!(compiled.skipped()[0].0, "bad");
        // The good rules still scan.
        let matched = compiled.scan(b"MALWARE_MARKER").expect("scan");
        assert_eq!(matched.len(), 1);
    }
}
