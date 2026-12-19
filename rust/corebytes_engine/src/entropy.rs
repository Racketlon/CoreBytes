//! Shannon entropy over raw bytes - the first analyser ported from Python.
//!
//! The Python reference is `Entropy.calculate_shannon_entropy`
//! (`src/corebytes/analysis/static/entropy.py`). Under the migration rule
//! (CLAUDE.md §3.2) this port must return the *same* value on the parity
//! corpus, so it mirrors the reference exactly: an empty input is `0.0`;
//! otherwise it sums, over each byte value that occurs, `-p * log2(p)`, with
//! `log2` computed as `ln(p) / ln(2)` to match CPython's `math.log(p, 2)`
//! (two logs, not the `log2` intrinsic). The result is bits per byte in
//! `[0.0, 8.0]`.

/// Compute the Shannon entropy of `data`, in bits per byte.
///
/// Iterates the 256 possible byte values in order and accumulates in that
/// order, so the floating-point rounding tracks the Python reference rather
/// than drifting into a different algorithm.
///
/// # Arguments
/// * `data` - the raw bytes to measure.
///
/// # Returns
/// Entropy in `[0.0, 8.0]`; `0.0` for empty input. Cannot panic: it only
/// counts bytes into a fixed 256-bin histogram and sums.
pub fn shannon_entropy_bits(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let len = data.len() as f64;
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    // ln(2) once: CPython's math.log(p, 2) is ln(p)/ln(2), so matching that path
    // keeps the ported value within floating-point noise of the reference.
    let ln2 = 2.0_f64.ln();
    let mut entropy = 0.0_f64;
    for &count in counts.iter() {
        if count > 0 {
            let p = count as f64 / len;
            entropy += -p * (p.ln() / ln2);
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::shannon_entropy_bits;

    #[test]
    fn empty_is_zero() {
        assert_eq!(shannon_entropy_bits(b""), 0.0);
    }

    #[test]
    fn constant_input_is_zero() {
        assert_eq!(shannon_entropy_bits(&[0u8; 4096]), 0.0);
        assert_eq!(shannon_entropy_bits(&[0xAB; 32]), 0.0);
    }

    #[test]
    fn uniform_over_all_bytes_is_eight_bits() {
        // Every one of the 256 values equally likely -> exactly 8 bits/byte.
        let data: Vec<u8> = (0..=255u8).collect();
        let e = shannon_entropy_bits(&data);
        assert!((e - 8.0).abs() < 1e-12, "got {e}");
    }

    #[test]
    fn two_equal_symbols_is_one_bit() {
        // Half 0x00, half 0xFF -> 1 bit/byte.
        let mut data = vec![0u8; 512];
        data.resize(1024, 0xFF);
        let e = shannon_entropy_bits(&data);
        assert!((e - 1.0).abs() < 1e-12, "got {e}");
    }
}
