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

/// One outbound `connect` observation: a process in the traced tree initiated a
/// network connection.
///
/// Inbound connections (a client reaching the box's own server) are `accept`ed,
/// not `connect`ed, so this event marks the box *reaching out* -- the shape of
/// a C2 beacon, a reverse shell, data exfiltration or a pivot agent. Only the
/// IP families are carried; other address families are dropped in-kernel.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    /// Thread-group id (the userspace PID) of the process that called connect.
    pub pid: u32,
    /// Real user id the process ran as.
    pub uid: u32,
    /// cgroup id the process belonged to (sandbox-scope confirmation).
    pub cgroup: u64,
    /// The process name (`comm`), NUL-padded.
    pub comm: [u8; COMM_LEN],
    /// Address family: `AF_INET` (2) or `AF_INET6` (10).
    pub family: u16,
    /// Destination port, host byte order.
    pub dport: u16,
    /// Destination address: the first 4 bytes for IPv4 (the rest zero), all 16
    /// for IPv6.
    pub addr: [u8; 16],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ConnectEvent {}

/// One namespace-manipulation observation: a process in the traced tree called
/// `unshare(2)` or `setns(2)`.
///
/// Creating a new user/mount/pid namespace is the entrypoint for a whole class
/// of kernel privilege escalations (an unprivileged process gains full
/// capabilities *inside* a fresh user namespace, then reaches kernel code paths
/// it could not before), and joining an existing namespace is how a container
/// escape (`nsenter`) tries to break out. The box's own `bwrap` creates its
/// namespaces once at startup; any *other* process doing this inside the box is
/// an escape attempt. The kernel program emits the raw flags; userspace decodes
/// them to namespace names and Python decides (invariant 9).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsEvent {
    /// Thread-group id (the userspace PID) of the calling process.
    pub pid: u32,
    /// Real user id the process ran as.
    pub uid: u32,
    /// cgroup id the process belonged to (sandbox-scope confirmation).
    pub cgroup: u64,
    /// The process name (`comm`), NUL-padded.
    pub comm: [u8; COMM_LEN],
    /// Which syscall: [`NS_OP_UNSHARE`] or [`NS_OP_SETNS`].
    pub op: u32,
    /// The syscall's namespace flags: `unshare`'s `flags`, or `setns`'s
    /// `nstype`. The `CLONE_NEW*` bits say which namespace(s) are involved.
    pub flags: u64,
}

/// `op` value for an `unshare(2)` observation.
pub const NS_OP_UNSHARE: u32 = 0;
/// `op` value for a `setns(2)` observation.
pub const NS_OP_SETNS: u32 = 1;

#[cfg(feature = "user")]
unsafe impl aya::Pod for NsEvent {}
