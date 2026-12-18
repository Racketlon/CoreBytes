//! Versioned IPC protocol for the privileged helper (CLAUDE.md invariant 11).
//!
//! The helper is the only CoreBytes component that will run as root. Invariant
//! 11 says it is "a fixed menu, not a shell": it accepts only an explicit list
//! of typed operations, validates every argument, and never runs a command line
//! built from caller or sample input. This module is that menu, as data: the
//! request/response types the unprivileged caller (the daemon or the GUI) and
//! the privileged helper exchange over a local socket / named pipe.
//!
//! The wire format is one JSON object per message. Every request carries
//! [`HELPER_PROTOCOL_VERSION`]; the helper rejects a mismatch rather than guess
//! at an unknown shape (fail closed, invariant 8). The menu is deliberately
//! small and closed - `#[serde(deny_unknown_fields)]` and a tagged enum mean an
//! unknown operation or a stray field is a parse error, never silently ignored.
//!
//! This module defines the *shape and bounds* of the protocol only. The parsing,
//! validation and (later) privileged dispatch live in the `corebytes_helper`
//! crate, which is what the fuzzer exercises. No operation here executes
//! anything; types carry no behaviour beyond serialization.

use serde::{Deserialize, Serialize};

/// The version of the helper IPC protocol this build speaks.
///
/// Separate from the engine fact `SCHEMA_VERSION`: the helper menu evolves
/// independently of the parser fact schema. Bump this whenever a request or
/// response type below changes shape. The caller stamps it and the helper pins
/// it; a mismatch is [`ErrorCode::UnsupportedProtocol`], never a best-effort
/// parse.
pub const HELPER_PROTOCOL_VERSION: u32 = 1;

/// Hard bounds on operation arguments, enforced before any privileged dispatch.
///
/// These are a security floor the helper applies to its *own* input regardless
/// of any softer limit the Python layer may pass later (defense in depth): a
/// request outside these ranges is rejected as [`ErrorCode::InvalidArgument`]
/// and never reaches a privileged code path. They are intentionally generous -
/// the point is to bound hostile or buggy input, not to be the product's tuning
/// knobs (those stay in the Python config and are clamped against these).
pub mod limits {
    /// Max length of an instance id, in bytes.
    pub const INSTANCE_ID_MAX_LEN: usize = 64;
    /// Smallest memory limit a sandbox may request (1 MiB). Below this a
    /// sandbox cannot run, so it is treated as a malformed argument.
    pub const MEMORY_BYTES_MIN: u64 = 1 << 20;
    /// Largest memory limit the helper will accept (64 GiB). A value above
    /// this is a crafted/overflowing request, not a real resource ask.
    pub const MEMORY_BYTES_MAX: u64 = 64u64 << 30;
    /// Smallest process-count limit (a sandbox needs at least one task).
    pub const PIDS_MIN: u32 = 1;
    /// Largest process-count limit the helper will accept.
    pub const PIDS_MAX: u32 = 4096;
    /// Smallest CPU-quota percentage (a sandbox needs a non-zero slice).
    pub const CPU_PERCENT_MIN: u8 = 1;
    /// Largest CPU-quota percentage (a full core's worth per the Python layer).
    pub const CPU_PERCENT_MAX: u8 = 100;
}

/// One request to the privileged helper: a protocol version and one operation.
///
/// `deny_unknown_fields` makes a stray top-level key a parse error, so a caller
/// (or an attacker on the socket) cannot smuggle extra data past the menu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    /// The protocol version the caller speaks; see [`HELPER_PROTOCOL_VERSION`].
    pub protocol_version: u32,
    /// The single operation to perform (the fixed menu).
    pub op: HelperOp,
}

/// Resource limits for a sandbox instance (cgroup v2 caps).
///
/// Every field is a bounded scalar - there is no free-form string the helper
/// would have to interpret. The accepted ranges are in [`limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Hard memory limit in bytes (`memory.max`).
    pub memory_bytes: u64,
    /// Maximum number of processes/threads (`pids.max`).
    pub pids: u32,
    /// CPU quota as a percentage of one core (mapped to `cpu.max`), 1..=100.
    pub cpu_percent: u8,
}

/// The fixed menu of typed operations (CLAUDE.md invariant 11).
///
/// Tagged by a `type` field and closed: an unknown tag is a parse error, so the
/// helper can never be asked to do something outside this list. Read-only
/// operations (`version`, `ping`, `status`) carry no arguments; the
/// state-changing ones take a validated instance id and bounded limits, never a
/// path or command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperOp {
    /// Report the helper and protocol versions (read-only).
    Version,
    /// Liveness check (read-only).
    Ping,
    /// Report the helper's state and known sandbox instances (read-only).
    Status,
    /// Set up the privileged parts of a detonation sandbox for an instance.
    StartSandbox {
        /// The instance id (validated: see `corebytes_helper`).
        instance: String,
        /// The resource caps to apply at start.
        limits: ResourceLimits,
    },
    /// Tear down a sandbox instance's privileged state.
    StopSandbox {
        /// The instance id to stop.
        instance: String,
    },
    /// Apply or adjust cgroup v2 resource limits on a running instance.
    SetLimits {
        /// The instance id to adjust.
        instance: String,
        /// The new resource caps.
        limits: ResourceLimits,
    },
    /// Migrate a caller-owned process into an instance's cgroup.
    ///
    /// The unprivileged box owner cannot move a process into the capped cgroup
    /// itself (cgroup v2 blocks a cross-hierarchy migration without write access
    /// to the common ancestor); the helper does it, but only after confirming the
    /// `pid` is owned by the requesting caller. No path or command line, just a
    /// bounded instance id and a pid.
    AttachProcess {
        /// The instance id whose cgroup the process joins.
        instance: String,
        /// The process id to migrate (must belong to the calling uid).
        pid: u32,
    },
}

/// One response from the helper: a protocol version and an outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperResponse {
    /// The protocol version the helper speaks; see [`HELPER_PROTOCOL_VERSION`].
    pub protocol_version: u32,
    /// What happened.
    pub outcome: Outcome,
}

impl HelperResponse {
    /// Wrap an [`Outcome`] in a response stamped with the current protocol
    /// version.
    ///
    /// # Arguments
    /// * `outcome` - the result to return to the caller.
    ///
    /// # Returns
    /// A [`HelperResponse`] carrying [`HELPER_PROTOCOL_VERSION`].
    pub fn new(outcome: Outcome) -> Self {
        Self {
            protocol_version: HELPER_PROTOCOL_VERSION,
            outcome,
        }
    }
}

/// The result of a request, tagged by a `kind` field.
///
/// A successful read-only op returns its data; a state-changing op returns
/// [`Outcome::Refused`] in a build where privileged execution is not enabled
/// (invariants 2 and 8); anything the helper could not accept returns
/// [`Outcome::Error`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    /// Answer to [`HelperOp::Version`].
    Version {
        /// The `corebytes_helper` crate version.
        helper_version: String,
        /// The protocol version; see [`HELPER_PROTOCOL_VERSION`].
        protocol_version: u32,
    },
    /// Answer to [`HelperOp::Ping`].
    Pong,
    /// Answer to [`HelperOp::Status`]: the known sandbox instances.
    Status {
        /// Known instances and whether each is running (empty while the helper
        /// manages no privileged state yet).
        instances: Vec<InstanceStatus>,
    },
    /// A state-changing operation completed successfully.
    Ok {
        /// The operation tag that succeeded (e.g. `start_sandbox`).
        operation: String,
        /// The instance it acted on.
        instance: String,
    },
    /// A well-formed, in-menu, valid state-changing request that this build
    /// declines to execute because privileged dispatch is not enabled.
    Refused {
        /// The operation tag that was refused (e.g. `start_sandbox`).
        operation: String,
        /// Why it was refused, for the caller's log.
        reason: String,
    },
    /// The request could not be accepted.
    Error {
        /// A machine-readable reason.
        code: ErrorCode,
        /// A human-readable explanation (no caller/sample input echoed).
        message: String,
    },
}

/// The state of one sandbox instance the helper knows about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceStatus {
    /// The instance id.
    pub instance: String,
    /// Whether the instance's privileged state is currently set up.
    pub running: bool,
}

/// A machine-readable reason a request was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The bytes were not a valid protocol request (bad JSON, unknown field,
    /// unknown operation tag).
    Malformed,
    /// The request's `protocol_version` is not [`HELPER_PROTOCOL_VERSION`].
    UnsupportedProtocol,
    /// A field was present but out of range or malformed (bad instance id,
    /// a limit outside [`limits`]).
    InvalidArgument,
    /// The operation named an instance the helper does not manage (e.g.
    /// `stop_sandbox` / `set_limits` on an unknown instance).
    NotFound,
    /// A valid operation failed while being carried out (e.g. a cgroup write
    /// error). The helper did not complete it; the caller should treat the
    /// sandbox state as unknown and fail closed.
    OperationFailed,
}
