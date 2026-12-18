#![forbid(unsafe_code)]
//! The privileged helper's unprivileged front door (CLAUDE.md invariant 11).
//!
//! Invariant 11: "the privileged helper is a fixed menu, not a shell." It
//! accepts only the typed operations in [`corebytes_schema::helper`], validates
//! every argument, checks the caller, and never builds a command line from
//! caller or sample input. This crate is the part of that contract that touches
//! the (hostile) bytes on the wire: it size-bounds, parses and validates one
//! request, then dispatches it.
//!
//! In this build the dispatcher is **fail-closed**: read-only operations
//! (`version`, `ping`, `status`) are answered, and every state-changing
//! operation is *refused* after validation - nothing is executed and nothing
//! runs as root (invariants 2 and 8). Wiring the privileged dispatch (cgroup
//! setup, mounts), the local socket and the caller check (`SO_PEERCRED` /
//! polkit) is a later, separately signed-off increment; when it lands, only the
//! refusing arms of [`dispatch`] change - the parsing and validation here stay
//! the single front door, and are what the fuzzer hammers.
//!
//! Nothing here panics on any input: [`handle`] always returns a well-formed
//! [`HelperResponse`], mapping every rejection to a typed [`Outcome::Error`].

use corebytes_schema::helper::{
    limits, ErrorCode, HelperOp, HelperRequest, HelperResponse, Outcome, ResourceLimits,
    HELPER_PROTOCOL_VERSION,
};

/// The helper crate version, reported by [`HelperOp::Version`].
pub const HELPER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The largest single request message the helper will read before parsing.
///
/// The menu is tiny, so a legitimate request is well under a kilobyte; anything
/// past this cap is hostile or buggy and is rejected before `serde_json` ever
/// walks it, bounding the work an attacker on the socket can cause.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Handle one raw request message and produce a response.
///
/// The whole unprivileged pipeline: size-bound, parse, validate, dispatch. It
/// never panics on any input and always returns a well-formed response, failing
/// closed to [`Outcome::Error`] on anything it cannot accept.
///
/// # Arguments
/// * `raw` - the bytes of one JSON request message.
///
/// # Returns
/// The [`HelperResponse`] to serialize back to the caller.
pub fn handle(raw: &[u8]) -> HelperResponse {
    HelperResponse::new(match parse_and_validate(raw) {
        Ok(op) => dispatch(&op),
        Err((code, message)) => Outcome::Error { code, message },
    })
}

/// Size-bound, parse and validate a raw request into an in-menu operation.
///
/// # Arguments
/// * `raw` - the bytes of one request message.
///
/// # Returns
/// The validated [`HelperOp`] on success, or an `(ErrorCode, message)` pair
/// describing why it was rejected. Fails closed: an oversized frame, invalid
/// JSON, an unknown field or operation tag, a protocol mismatch or an
/// out-of-range argument all return an error rather than a best-effort parse.
fn parse_and_validate(raw: &[u8]) -> Result<HelperOp, (ErrorCode, String)> {
    if raw.len() > MAX_REQUEST_BYTES {
        return Err((
            ErrorCode::Malformed,
            "request exceeds the size limit".into(),
        ));
    }
    // `deny_unknown_fields` on the request types makes a stray key or an unknown
    // operation tag a parse error here, not something silently accepted.
    let req: HelperRequest = serde_json::from_slice(raw)
        .map_err(|_| (ErrorCode::Malformed, "not a valid helper request".into()))?;
    if req.protocol_version != HELPER_PROTOCOL_VERSION {
        return Err((
            ErrorCode::UnsupportedProtocol,
            format!(
                "unsupported protocol version {} (this helper speaks {HELPER_PROTOCOL_VERSION})",
                req.protocol_version
            ),
        ));
    }
    validate_op(&req.op)?;
    Ok(req.op)
}

/// Validate an operation's arguments against the fixed bounds.
///
/// Read-only operations carry no arguments. State-changing operations must have
/// a well-formed instance id and (where present) in-range limits before they can
/// be dispatched.
///
/// # Arguments
/// * `op` - the parsed operation.
///
/// # Returns
/// `Ok(())` if every argument is in range, else an `(ErrorCode, message)`.
fn validate_op(op: &HelperOp) -> Result<(), (ErrorCode, String)> {
    match op {
        HelperOp::Version | HelperOp::Ping | HelperOp::Status => Ok(()),
        HelperOp::StopSandbox { instance } => validate_instance(instance),
        // `caps` rather than `limits` to avoid shadowing the bounds module.
        HelperOp::StartSandbox {
            instance,
            limits: caps,
        }
        | HelperOp::SetLimits {
            instance,
            limits: caps,
        } => {
            validate_instance(instance)?;
            validate_limits(caps)
        }
    }
}

/// Validate a sandbox instance id against a strict allowlist.
///
/// Accepts 1..=[`limits::INSTANCE_ID_MAX_LEN`] bytes of lowercase ASCII
/// alphanumerics and `-`, not starting with `-`. This is an allowlist, not a
/// denylist: the id can never hold a path separator, whitespace, NUL, `..` as a
/// path component boundary or a shell metacharacter, so even once a privileged
/// dispatcher uses it to build a cgroup path it cannot traverse out of the
/// helper's own tree (invariant 11 - never a command line or path escape from
/// caller input).
///
/// # Arguments
/// * `instance` - the candidate id.
///
/// # Returns
/// `Ok(())` if the id matches the allowlist, else an `InvalidArgument` error.
fn validate_instance(instance: &str) -> Result<(), (ErrorCode, String)> {
    let ok = !instance.is_empty()
        && instance.len() <= limits::INSTANCE_ID_MAX_LEN
        && !instance.starts_with('-')
        && instance
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err((ErrorCode::InvalidArgument, "invalid instance id".into()))
    }
}

/// Validate resource limits against the bounds in [`limits`].
///
/// # Arguments
/// * `caps` - the requested limits.
///
/// # Returns
/// `Ok(())` if memory, pids and CPU are each in range, else an
/// `InvalidArgument` error. A zero or overflowing value is out of range by
/// construction, so a crafted request cannot ask for an unbounded sandbox.
fn validate_limits(caps: &ResourceLimits) -> Result<(), (ErrorCode, String)> {
    let within = (limits::MEMORY_BYTES_MIN..=limits::MEMORY_BYTES_MAX).contains(&caps.memory_bytes)
        && (limits::PIDS_MIN..=limits::PIDS_MAX).contains(&caps.pids)
        && (limits::CPU_PERCENT_MIN..=limits::CPU_PERCENT_MAX).contains(&caps.cpu_percent);
    if within {
        Ok(())
    } else {
        Err((
            ErrorCode::InvalidArgument,
            "resource limit out of range".into(),
        ))
    }
}

/// Dispatch a validated operation to an outcome.
///
/// Read-only operations are answered. State-changing operations are **refused**:
/// privileged execution is not enabled in this build, so nothing is done as root
/// (invariants 2 and 8). When the privileged dispatch lands only these arms
/// change.
///
/// # Arguments
/// * `op` - a validated, in-menu operation.
///
/// # Returns
/// The [`Outcome`] for the operation.
fn dispatch(op: &HelperOp) -> Outcome {
    match op {
        HelperOp::Version => Outcome::Version {
            helper_version: HELPER_VERSION.to_string(),
            protocol_version: HELPER_PROTOCOL_VERSION,
        },
        HelperOp::Ping => Outcome::Pong,
        HelperOp::Status => Outcome::Status {
            instances: Vec::new(),
        },
        HelperOp::StartSandbox { .. } => refused("start_sandbox"),
        HelperOp::StopSandbox { .. } => refused("stop_sandbox"),
        HelperOp::SetLimits { .. } => refused("set_limits"),
    }
}

/// Build a [`Outcome::Refused`] for a state-changing operation.
///
/// # Arguments
/// * `operation` - the operation tag being refused.
///
/// # Returns
/// A refusal carrying a fixed reason (no caller input is echoed).
fn refused(operation: &str) -> Outcome {
    Outcome::Refused {
        operation: operation.to_string(),
        reason: "privileged execution is not enabled in this build".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run a request given as JSON text and return the outcome.
    fn outcome(json: &str) -> Outcome {
        handle(json.as_bytes()).outcome
    }

    #[test]
    fn version_and_ping_and_status_are_answered() {
        assert!(matches!(
            outcome(r#"{"protocol_version":1,"op":{"type":"version"}}"#),
            Outcome::Version {
                protocol_version: 1,
                ..
            }
        ));
        assert_eq!(
            outcome(r#"{"protocol_version":1,"op":{"type":"ping"}}"#),
            Outcome::Pong
        );
        assert_eq!(
            outcome(r#"{"protocol_version":1,"op":{"type":"status"}}"#),
            Outcome::Status { instances: vec![] }
        );
    }

    #[test]
    fn valid_state_changing_ops_are_refused_not_executed() {
        let start = r#"{"protocol_version":1,"op":{"type":"start_sandbox",
            "instance":"run-01","limits":{"memory_bytes":1073741824,"pids":512,
            "cpu_percent":50}}}"#;
        match outcome(start) {
            Outcome::Refused { operation, .. } => assert_eq!(operation, "start_sandbox"),
            other => panic!("expected refusal, got {other:?}"),
        }
        let stop = r#"{"protocol_version":1,"op":{"type":"stop_sandbox","instance":"run-01"}}"#;
        assert!(matches!(outcome(stop), Outcome::Refused { .. }));
    }

    #[test]
    fn unknown_operation_or_field_is_malformed() {
        // Unknown operation tag.
        assert!(matches!(
            outcome(r#"{"protocol_version":1,"op":{"type":"rm_rf"}}"#),
            Outcome::Error {
                code: ErrorCode::Malformed,
                ..
            }
        ));
        // Stray top-level field (deny_unknown_fields).
        assert!(matches!(
            outcome(r#"{"protocol_version":1,"op":{"type":"ping"},"extra":true}"#),
            Outcome::Error {
                code: ErrorCode::Malformed,
                ..
            }
        ));
        // Not JSON at all.
        assert!(matches!(
            outcome("not json"),
            Outcome::Error {
                code: ErrorCode::Malformed,
                ..
            }
        ));
    }

    #[test]
    fn protocol_mismatch_is_rejected() {
        assert!(matches!(
            outcome(r#"{"protocol_version":2,"op":{"type":"ping"}}"#),
            Outcome::Error {
                code: ErrorCode::UnsupportedProtocol,
                ..
            }
        ));
    }

    /// Build a `stop_sandbox` request for `instance` as valid JSON.
    ///
    /// Serializing through the typed request guarantees correct JSON escaping
    /// (e.g. a NUL becomes `\u0000`, not an invalid raw byte), so the id reaches
    /// validation instead of failing as malformed JSON first.
    fn stop_request(instance: &str) -> Vec<u8> {
        let req = HelperRequest {
            protocol_version: HELPER_PROTOCOL_VERSION,
            op: HelperOp::StopSandbox {
                instance: instance.to_string(),
            },
        };
        serde_json::to_vec(&req).expect("request serializes")
    }

    #[test]
    fn bad_instance_id_is_invalid_argument() {
        for bad in [
            "",              // empty
            "-leading",      // leading hyphen
            "Upper",         // uppercase
            "has space",     // whitespace
            "../etc",        // path traversal characters
            "a/b",           // path separator
            "null\0byte",    // NUL
            &"x".repeat(65), // too long
        ] {
            assert!(
                matches!(
                    handle(&stop_request(bad)).outcome,
                    Outcome::Error {
                        code: ErrorCode::InvalidArgument,
                        ..
                    }
                ),
                "instance {bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn valid_instance_ids_are_accepted() {
        for good in ["a", "run-01", "0abc", "x".repeat(64).as_str()] {
            assert!(
                matches!(handle(&stop_request(good)).outcome, Outcome::Refused { .. }),
                "instance {good:?} should pass validation"
            );
        }
    }

    #[test]
    fn out_of_range_limits_are_invalid_argument() {
        // memory below the floor, pids zero, cpu over 100: each must be rejected.
        for caps in [
            r#"{"memory_bytes":1024,"pids":512,"cpu_percent":50}"#, // mem too small
            r#"{"memory_bytes":1073741824,"pids":0,"cpu_percent":50}"#, // pids zero
            r#"{"memory_bytes":1073741824,"pids":512,"cpu_percent":101}"#, // cpu > 100
            r#"{"memory_bytes":9999999999999999,"pids":512,"cpu_percent":50}"#, // mem huge
        ] {
            let json = format!(
                r#"{{"protocol_version":1,"op":{{"type":"set_limits","instance":"run-01","limits":{caps}}}}}"#
            );
            assert!(
                matches!(
                    handle(json.as_bytes()).outcome,
                    Outcome::Error {
                        code: ErrorCode::InvalidArgument,
                        ..
                    }
                ),
                "limits {caps} should be rejected"
            );
        }
    }

    #[test]
    fn oversized_request_is_rejected_without_parsing() {
        let big = vec![b'{'; MAX_REQUEST_BYTES + 1];
        assert!(matches!(
            handle(&big).outcome,
            Outcome::Error {
                code: ErrorCode::Malformed,
                ..
            }
        ));
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        // A coarse stand-in for the fuzzer: handle must return, never panic.
        for seed in 0u16..=512 {
            let bytes: Vec<u8> = (0..seed)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            let _ = handle(&bytes);
        }
    }
}
