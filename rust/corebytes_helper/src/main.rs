#![forbid(unsafe_code)]
//! `corebytes-helper` executable: read one request, write one response.
//!
//! This one-shot stdin -> stdout form is the testable shape of the privileged
//! helper while the local socket, caller check (`SO_PEERCRED` / polkit) and
//! privileged dispatch are not yet built. It executes nothing privileged: it
//! runs the same [`corebytes_helper::handle`] pipeline the socket server will,
//! so a state-changing request is validated and then refused (invariants 2, 8,
//! 11). The future socket server replaces this `main`, not the library.

use std::io::{Read, Write};
use std::process::ExitCode;

use corebytes_helper::{handle, MAX_REQUEST_BYTES};
use corebytes_schema::helper::Outcome;

/// Read one request from stdin, write one JSON response line to stdout.
///
/// The read is bounded to one byte past [`MAX_REQUEST_BYTES`] so an over-long
/// frame is still delivered to [`handle`], which rejects it, instead of growing
/// memory without limit on a hostile pipe.
///
/// # Returns
/// `ExitCode::SUCCESS` when the request was handled (answered or deliberately
/// refused); `ExitCode::from(2)` when it was rejected as an error or could not
/// be read/written. Non-zero never means "ran as root" - this build never does.
fn main() -> ExitCode {
    let mut raw = Vec::new();
    if std::io::stdin()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .is_err()
    {
        let _ = writeln!(
            std::io::stderr(),
            "corebytes-helper: could not read request"
        );
        return ExitCode::from(2);
    }

    let response = handle(&raw);
    let is_error = matches!(&response.outcome, Outcome::Error { .. });

    // Serializing our own plain response types cannot fail in practice; if it
    // somehow did, fail closed rather than emit a partial line.
    match serde_json::to_vec(&response) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            if std::io::stdout().write_all(&bytes).is_err() {
                return ExitCode::from(2);
            }
        }
        Err(_) => return ExitCode::from(2),
    }

    if is_error {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
