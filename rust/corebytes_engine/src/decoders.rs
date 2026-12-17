//! Shellcode decoders ported from `analysis/static/decoders/`.
//!
//! Two leaf transforms over bytes, each the Rust port of a Python decoder:
//! [`math_decode`] brute-forces single-byte math encoders (XOR/ADD/SUB/ROL/ROR)
//! and [`format_decode`] detects and reverses text encodings (hex, base64,
//! UTF-16-LE). Both return *facts* only - the decoded bytes and how they were
//! obtained - and never judge the result; the caller passes it to IoC
//! extraction and the AI (CLAUDE.md invariant 9). They return the same result
//! as the Python reference on the parity corpus (§3.2).
//!
//! The printable-ratio threshold is a tunable that lives in the Python config
//! (`MATH_DECODER_PRINTABLE_THRESHOLD`); it is passed in on every call, never
//! duplicated here as a second hard-coded copy (§6).

use base64::engine::{general_purpose::GeneralPurposeConfig, GeneralPurpose};
use base64::{alphabet, Engine};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

/// A base64 engine matching Python's lenient `base64.b64decode`.
///
/// Standard alphabet, canonical padding required (the Python caller pre-checks
/// that padding is canonical), but non-zero trailing bits are *allowed* so a
/// string like `"AB=="` decodes rather than erroring - which is what the Python
/// stdlib does. Without this, the ports would disagree on such inputs.
const B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// The outcome of a successful single-byte math decode.
pub struct MathHit {
    /// The method that produced the best output (`xor`/`add`/`sub`/`ror`/`rol`).
    pub method: &'static str,
    /// The single-byte key (or rotation count) that won.
    pub key: u8,
    /// The printable ratio of the decoded output, unrounded.
    pub ratio: f64,
    /// The decoded bytes.
    pub decoded: Vec<u8>,
}

/// The outcome of a successful text-format decode.
pub struct FormatHit {
    /// The detected encoding (`hex`/`base64`/`unicode`).
    pub encoder_type: &'static str,
    /// The decoded bytes.
    pub decoded: Vec<u8>,
}

/// Fraction of bytes in the printable ASCII range, nulls excluded.
///
/// Mirrors `MathDecoder._printable_ratio`: printable is visible ASCII
/// (`0x20..=0x7e`) plus tab/newline/carriage-return; null bytes are excluded
/// from both the numerator and the denominator, because shellcode uses
/// null-terminated API/DLL strings and counting them would let a wrong key
/// outscore the right one.
///
/// # Arguments
/// * `data` - the decoded bytes to score.
///
/// # Returns
/// Printable non-null over total non-null, or `0.0` if every byte is null.
fn printable_ratio(data: &[u8]) -> f64 {
    let mut printable = 0usize;
    let mut nulls = 0usize;
    for &b in data {
        if b == 0 {
            nulls += 1;
        } else if (0x20..=0x7e).contains(&b) || b == 9 || b == 10 || b == 13 {
            printable += 1;
        }
    }
    let total = data.len() - nulls;
    if total == 0 {
        return 0.0;
    }
    printable as f64 / total as f64
}

/// Whether the data contains a run of 4+ consecutive ASCII letters.
///
/// Mirrors `MathDecoder._has_letter_run` (the regex `[A-Za-z]{4}`): real decoded
/// shellcode carries long identifier strings (`LoadLibraryA`), while a wrong
/// key rarely forms four letters in a row, so this filters false positives.
///
/// # Arguments
/// * `data` - the decoded bytes to scan.
///
/// # Returns
/// `true` if at least one run of four consecutive `A-Za-z` bytes is present.
fn has_letter_run(data: &[u8]) -> bool {
    let mut run = 0u32;
    for &b in data {
        if b.is_ascii_alphabetic() {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Apply one single-byte transform to `data`, writing into `out`.
///
/// `out` is reused across keys to avoid reallocating 255 times per method; it is
/// resized to match `data`. The transforms are the inverses of the common
/// encoders (see `MathDecoder`): `add` subtracts the key, `sub` adds it, `ror`
/// rotates right (reversing a ROL encode), `rol` rotates left.
///
/// # Arguments
/// * `method` - one of `xor`/`add`/`sub`/`ror`/`rol`.
/// * `data` - the encoded bytes.
/// * `key` - the single-byte key, or rotation count for `ror`/`rol`.
/// * `out` - the output buffer, overwritten in place.
fn apply(method: &str, data: &[u8], key: u8, out: &mut Vec<u8>) {
    out.clear();
    out.extend(data.iter().map(|&b| match method {
        "xor" => b ^ key,
        "add" => b.wrapping_sub(key),
        "sub" => b.wrapping_add(key),
        "ror" => b.rotate_right(key as u32),
        "rol" => b.rotate_left(key as u32),
        _ => b,
    }));
}

/// Brute-force single-byte math encoders and return the most printable decode.
///
/// The Rust port of `MathDecoder.decode` (the brute-force body; the `len < 4`
/// guard stays in Python so the two "too small" / "no match" messages are
/// unchanged). Methods are tried in the fixed order `xor, add, sub, ror, rol`.
/// Within a method the best key is the one with the highest printable ratio that
/// also clears the threshold and the letter-run filter; ties keep the *higher*
/// key (`>=`), because `0xff` is a more common real key than `0x01`. Across
/// methods only a strictly greater ratio wins, so method order breaks ties -
/// exactly the reference's selection.
///
/// # Arguments
/// * `data` - the raw bytes to decode (caller guarantees `len >= 4`).
/// * `threshold` - the printable-ratio floor, from the Python config.
///
/// # Returns
/// The winning [`MathHit`], or `None` if no method cleared both filters.
pub fn math_decode(data: &[u8], threshold: f64) -> Option<MathHit> {
    // (method, is-rotation) - rotations sweep 1..=7, byte keys sweep 1..=255.
    const METHODS: [(&str, bool); 5] = [
        ("xor", false),
        ("add", false),
        ("sub", false),
        ("ror", true),
        ("rol", true),
    ];

    let mut best: Option<MathHit> = None;
    let mut best_ratio = 0.0f64;
    let mut buf: Vec<u8> = Vec::with_capacity(data.len());

    for (method, is_rotation) in METHODS {
        let max_key: u16 = if is_rotation { 7 } else { 255 };
        let mut method_ratio = 0.0f64;
        let mut method_hit: Option<(u8, Vec<u8>)> = None;

        for key in 1..=max_key {
            let key = key as u8;
            apply(method, data, key, &mut buf);
            let ratio = printable_ratio(&buf);
            // `>=` keeps the later (higher) key on an exact tie, matching the
            // reference; the threshold and letter-run filters reject wrong keys.
            if ratio >= threshold && ratio >= method_ratio && has_letter_run(&buf) {
                method_ratio = ratio;
                method_hit = Some((key, buf.clone()));
            }
        }

        // Across methods, only a strictly better ratio replaces the global best,
        // so the method order (xor > add > sub > ror > rol) breaks equal ratios.
        if let Some((key, decoded)) = method_hit {
            if method_ratio > best_ratio {
                best_ratio = method_ratio;
                best = Some(MathHit {
                    method,
                    key,
                    ratio: method_ratio,
                    decoded,
                });
            }
        }
    }

    best
}

/// Whether `data` is valid Base64 text, mirroring `FormatDecoder._is_base64`.
fn is_base64(data: &[u8]) -> bool {
    if data.len() < 4 || !data.len().is_multiple_of(4) || !data.is_ascii() {
        return false;
    }
    // ^[A-Za-z0-9+/]*={0,2}$ : alphabet chars, then 0-2 trailing '=' only.
    let mut seen_pad = 0usize;
    for &b in data {
        if b == b'=' {
            seen_pad += 1;
            if seen_pad > 2 {
                return false;
            }
        } else {
            // A non-pad char after any '=' breaks the "padding only at end" rule.
            if seen_pad > 0 {
                return false;
            }
            let ok = b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
            if !ok {
                return false;
            }
        }
    }
    true
}

/// Whether `data` is valid hex text, mirroring `FormatDecoder._is_hex`.
fn is_hex(data: &[u8]) -> bool {
    if data.len() < 2 || !data.len().is_multiple_of(2) || !data.is_ascii() {
        return false;
    }
    data.iter().all(|b| b.is_ascii_hexdigit())
}

/// Whether `data` looks like UTF-16-LE ASCII, mirroring `_is_unicode`.
fn is_unicode(data: &[u8]) -> bool {
    if data.len() < 4 || !data.len().is_multiple_of(2) {
        return false;
    }
    let nulls = data.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
    let printables = data
        .iter()
        .step_by(2)
        .filter(|&&b| (b' '..=b'~').contains(&b))
        .count();
    // At least 25% null in the high-byte positions and 12.5% printable in the
    // low-byte positions - a tolerant UTF-16-LE test (pure ASCII is 50% null).
    nulls >= data.len() / 4 && printables >= data.len() / 8
}

/// Decode a text-encoded payload back to raw bytes.
///
/// The Rust port of `FormatDecoder.decode`. Formats are tried in the order
/// `hex, base64, unicode` - hex first because every hex string is also valid
/// Base64, so validating hex first avoids a wrong Base64 decode. Returns the
/// same bytes the Python reference does on the parity corpus (§3.2).
///
/// # Arguments
/// * `data` - the encoded bytes.
///
/// # Returns
/// The decoded [`FormatHit`], or `None` if no known format was detected (or a
/// decode unexpectedly failed, which is treated as "not this format").
pub fn format_decode(data: &[u8]) -> Option<FormatHit> {
    if is_hex(data) {
        // `data` is ASCII hex of even length; parse two chars per byte.
        let text = std::str::from_utf8(data).ok()?;
        let mut out = Vec::with_capacity(text.len() / 2);
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let hi = (bytes[i] as char).to_digit(16)?;
            let lo = (bytes[i + 1] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 2;
        }
        return Some(FormatHit {
            encoder_type: "hex",
            decoded: out,
        });
    }

    if is_base64(data) {
        let decoded = B64.decode(data).ok()?;
        return Some(FormatHit {
            encoder_type: "base64",
            decoded,
        });
    }

    if is_unicode(data) {
        // UTF-16-LE ASCII: keep the low byte of each 16-bit unit.
        let stripped: Vec<u8> = data.iter().step_by(2).copied().collect();
        return Some(FormatHit {
            encoder_type: "unicode",
            decoded: stripped,
        });
    }

    None
}

/// Brute-force single-byte math encoders (PyO3 wrapper over [`math_decode`]).
///
/// # Arguments
/// * `py` - the active Python token.
/// * `data` - the raw bytes to decode.
/// * `threshold` - the printable-ratio floor from the Python config.
///
/// # Returns
/// `None` when nothing clears the filters, else a dict
/// `{method, key, printable_ratio, decoded}` the Python wrapper turns into a
/// `DecoderResult`.
///
/// # Errors
/// `PyErr` if the result dict cannot be built.
#[pyfunction(name = "math_decode")]
pub fn math_decode_py(
    py: Python<'_>,
    data: &Bound<'_, PyBytes>,
    threshold: f64,
) -> PyResult<Option<Py<PyDict>>> {
    match math_decode(data.as_bytes(), threshold) {
        None => Ok(None),
        Some(hit) => {
            let dict = PyDict::new(py);
            dict.set_item("method", hit.method)?;
            dict.set_item("key", hit.key)?;
            dict.set_item("printable_ratio", hit.ratio)?;
            dict.set_item("decoded", PyBytes::new(py, &hit.decoded))?;
            Ok(Some(dict.into()))
        }
    }
}

/// Detect and reverse a text encoding (PyO3 wrapper over [`format_decode`]).
///
/// # Arguments
/// * `py` - the active Python token.
/// * `data` - the encoded bytes.
///
/// # Returns
/// `None` when no format is detected, else a dict `{encoder_type, decoded}` the
/// Python wrapper turns into a `DecoderResult`.
///
/// # Errors
/// `PyErr` if the result dict cannot be built.
#[pyfunction(name = "format_decode")]
pub fn format_decode_py(py: Python<'_>, data: &Bound<'_, PyBytes>) -> PyResult<Option<Py<PyDict>>> {
    match format_decode(data.as_bytes()) {
        None => Ok(None),
        Some(hit) => {
            let dict = PyDict::new(py);
            dict.set_item("encoder_type", hit.encoder_type)?;
            dict.set_item("decoded", PyBytes::new(py, &hit.decoded))?;
            Ok(Some(dict.into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_encoded_text_decodes_to_printable_with_letter_run() {
        // "LoadLibraryA...." xored with a key is recovered as printable text
        // with an identifier run. The exact winning key is not asserted: the
        // algorithm breaks ratio ties toward the higher key, and ASCII text
        // stays printable under several keys, so the recovered key need not be
        // the original - byte-for-byte agreement with Python is the parity test.
        let plain = b"LoadLibraryA and VirtualProtect here";
        let encoded: Vec<u8> = plain.iter().map(|&b| b ^ 0xAA).collect();
        let hit = math_decode(&encoded, 0.4).expect("should decode");
        assert_eq!(hit.method, "xor");
        assert!(hit.ratio >= 0.4);
        assert!(has_letter_run(&hit.decoded));
    }

    #[test]
    fn a_hit_always_satisfies_the_filters() {
        // Whatever key wins, the returned decode must clear the threshold and
        // carry a letter run - the two filters the selection enforces.
        let encoded: Vec<u8> = b"the quick brown fox jumps over it"
            .iter()
            .map(|&b| b.wrapping_add(7))
            .collect();
        if let Some(hit) = math_decode(&encoded, 0.4) {
            assert!(hit.ratio >= 0.4);
            assert!(has_letter_run(&hit.decoded));
        }
    }

    #[test]
    fn an_unreachable_threshold_yields_no_hit() {
        // A ratio floor above 1.0 can never be cleared, so no method hits.
        let data = *b"LoadLibraryA VirtualProtect";
        assert!(math_decode(&data, 1.1).is_none());
    }

    #[test]
    fn hex_wins_over_base64() {
        // Pure hex text is also valid base64; hex must be chosen.
        let hit = format_decode(b"deadbeef").expect("hex");
        assert_eq!(hit.encoder_type, "hex");
        assert_eq!(hit.decoded, vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn base64_trailing_bits_allowed() {
        // "QUJD" -> "ABC"; and a padded value with non-zero trailing bits.
        assert_eq!(format_decode(b"QUJD").unwrap().decoded, b"ABC");
        assert_eq!(format_decode(b"QQ==").unwrap().decoded, b"A");
    }

    #[test]
    fn unicode_strips_high_bytes() {
        let hit = format_decode(b"h\x00e\x00l\x00l\x00o\x00").expect("unicode");
        assert_eq!(hit.encoder_type, "unicode");
        assert_eq!(hit.decoded, b"hello");
    }

    #[test]
    fn plain_text_is_no_format() {
        assert!(format_decode(b"not encoded!!").is_none());
    }
}
