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

/// One single-byte transform, as an enum so the inner loop branches on a cheap
/// tag instead of matching a `&str` per byte (the brute force runs this millions
/// of times on a large section).
#[derive(Clone, Copy)]
enum Op {
    /// XOR with the key (symmetric).
    Xor,
    /// Reverse an ADD encode: subtract the key.
    Add,
    /// Reverse a SUB encode: add the key.
    Sub,
    /// Reverse a ROL encode: rotate right by `key` bits.
    Ror,
    /// Reverse a ROR encode: rotate left by `key` bits.
    Rol,
}

impl Op {
    /// The method name the Python `DecoderResult` metadata uses.
    fn name(self) -> &'static str {
        match self {
            Op::Xor => "xor",
            Op::Add => "add",
            Op::Sub => "sub",
            Op::Ror => "ror",
            Op::Rol => "rol",
        }
    }

    /// Apply the transform to one byte.
    #[inline(always)]
    fn apply(self, b: u8, key: u8) -> u8 {
        match self {
            Op::Xor => b ^ key,
            Op::Add => b.wrapping_sub(key),
            Op::Sub => b.wrapping_add(key),
            Op::Ror => b.rotate_right(key as u32),
            Op::Rol => b.rotate_left(key as u32),
        }
    }
}

/// Whether a transformed byte is "printable non-null" for the ratio.
///
/// Visible ASCII (`0x20..=0x7e`) plus tab/newline/carriage-return; the null
/// check is done by the caller (nulls are excluded from numerator *and*
/// denominator).
#[inline(always)]
fn is_printable(t: u8) -> bool {
    (0x20..=0x7e).contains(&t) || t == 9 || t == 10 || t == 13
}

/// Whether the transformed bytes contain 4+ consecutive ASCII letters.
///
/// The positional part of the filter (a histogram cannot see adjacency), run
/// only for keys that already clear the ratio gate. Transforms the bytes on the
/// fly and short-circuits on the first run of four, so it never allocates and
/// usually stops early.
///
/// # Arguments
/// * `op` - the transform to apply per byte.
/// * `data` - the encoded bytes.
/// * `key` - the single-byte key / rotation count.
///
/// # Returns
/// `true` if a run of four consecutive `A-Za-z` transformed bytes exists.
#[inline]
fn letter_run_after(op: Op, data: &[u8], key: u8) -> bool {
    let mut run = 0u32;
    for &b in data {
        if op.apply(b, key).is_ascii_alphabetic() {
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
/// **Histogram trick.** Each transform is a bijection on the byte space, so the
/// printable ratio of a key depends only on the input's byte *histogram*, not
/// its order: it is computed in O(256) per key from a one-time O(n) histogram
/// instead of an O(n) scan per key. The order-sensitive letter-run check is then
/// run (O(n)) *only* for keys that already clear the ratio gate - typically none
/// on random data (ratio < threshold) and a handful on a real encode. This is an
/// exact-parity speedup: the ratio is the same integer `printable/total` and the
/// combined condition is the same boolean (AND is order-independent), it just
/// skips the positional pass for keys that cannot win (CLAUDE.md §3.2).
///
/// # Arguments
/// * `data` - the raw bytes to decode (caller guarantees `len >= 4`).
/// * `threshold` - the printable-ratio floor, from the Python config.
///
/// # Returns
/// The winning [`MathHit`], or `None` if no method cleared both filters.
pub fn math_decode(data: &[u8], threshold: f64) -> Option<MathHit> {
    // (op, max-key) - rotations sweep 1..=7, byte keys sweep 1..=255.
    const METHODS: [(Op, u16); 5] = [
        (Op::Xor, 255),
        (Op::Add, 255),
        (Op::Sub, 255),
        (Op::Ror, 7),
        (Op::Rol, 7),
    ];

    // One pass over the input: how many times each byte value occurs. The ratio
    // for every (op, key) is then a 256-entry fold over this.
    let mut hist = [0usize; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    let n = data.len();

    let mut best: Option<MathHit> = None;
    let mut best_ratio = 0.0f64;

    for (op, max_key) in METHODS {
        let mut method_ratio = 0.0f64;
        let mut method_key: Option<u8> = None;

        for key in 1..=max_key {
            let key = key as u8;
            // Ratio from the histogram: fold input value counts onto their
            // transformed targets (a bijection), O(256) not O(n).
            let mut printable = 0usize;
            let mut nulls = 0usize;
            for (v, &count) in hist.iter().enumerate() {
                if count == 0 {
                    continue;
                }
                let t = op.apply(v as u8, key);
                if t == 0 {
                    nulls += count;
                } else if is_printable(t) {
                    printable += count;
                }
            }
            let total = n - nulls;
            let ratio = if total == 0 {
                0.0
            } else {
                printable as f64 / total as f64
            };
            // `>=` keeps the later (higher) key on an exact tie, matching the
            // reference. The cheap ratio gate runs first; only a key that could
            // win pays for the O(n) letter-run pass (same boolean as evaluating
            // all three conditions, AND being order-independent).
            if ratio >= threshold && ratio >= method_ratio && letter_run_after(op, data, key) {
                method_ratio = ratio;
                method_key = Some(key);
            }
        }

        // Across methods, only a strictly better ratio replaces the global best,
        // so the method order (xor > add > sub > ror > rol) breaks equal ratios.
        if let Some(key) = method_key {
            if method_ratio > best_ratio {
                best_ratio = method_ratio;
                // Materialise the decoded bytes only now, for the one winning
                // key per method that improves the global best (rare).
                let decoded: Vec<u8> = data.iter().map(|&b| op.apply(b, key)).collect();
                best = Some(MathHit {
                    method: op.name(),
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

    /// Reference "4+ consecutive ASCII letters" check, used by the tests to
    /// assert a hit's decoded output; the production path folds this into
    /// [`score`].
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
