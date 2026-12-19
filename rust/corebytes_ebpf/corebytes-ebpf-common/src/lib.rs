//! Fact types shared between the kernel programs and the userspace reader.
//!
//! These structs cross the BPF ring buffer verbatim, so they are `#[repr(C)]`
//! and hold only plain-old-data. They carry *observations* (who ran what, who
//! opened which path), never a verdict or a trusted marker -- Python decides
//! (CLAUDE.md invariant 9). Keep them small: every byte is reserved in the ring
//! buffer on every event.
#![no_std]

/// How many bytes of a process name (`comm`) an event carries. The kernel caps
/// `comm` at 16 bytes including the NUL, so this matches `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;

/// How many bytes of an exec path an event carries. Bounded so the event has a
/// fixed size in the ring buffer; longer paths are truncated (the leading path
/// is what identifies the binary, e.g. `/usr/bin/…`).
pub const FILENAME_LEN: usize = 128;

/// One `execve` observation: a process in the traced tree ran a program.
///
/// Fields are filled in by the kernel program and read back unaligned in
/// userspace. `comm` and `filename` are NUL-padded byte buffers, not Rust
/// strings; userspace reads up to the first NUL.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    /// Thread-group id (the userspace PID) of the process that called execve.
    pub pid: u32,
    /// Real user id the process ran as at exec time.
    pub uid: u32,
    /// cgroup id the process belonged to -- used to confirm it is in the
    /// sandboxed subtree, and carried for diagnostics.
    pub cgroup: u64,
    /// The process name (`comm`), NUL-padded.
    pub comm: [u8; COMM_LEN],
    /// The exec path as passed to execve, NUL-padded and truncated to fit.
    pub filename: [u8; FILENAME_LEN],
}

// Userspace only: let aya treat the struct as a plain byte blob it can read out
// of the ring buffer. The kernel crate never enables this feature, so it stays
// no_std and never links aya (a std crate).
#[cfg(feature = "user")]
unsafe impl aya::Pod for ExecEvent {}
