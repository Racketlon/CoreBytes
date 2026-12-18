//! Caller authentication by kernel-reported socket credentials.
//!
//! The helper trusts *who the kernel says* is on the other end of the socket,
//! never anything in the message (CLAUDE.md invariant 11). `SO_PEERCRED` gives
//! the connecting process's uid/gid/pid as recorded by the kernel at connect
//! time; a sample or a compromised client cannot forge it.
//!
//! This is the only place in the helper that uses `unsafe`: `std`'s
//! `UnixStream::peer_cred` is still unstable on the stable toolchain, so the
//! credential is read with a single, bounded `getsockopt`. The rest of the
//! crate stays `deny(unsafe_code)`.

// The one audited exception to the crate-wide deny(unsafe_code).
#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Return the uid of the process connected on `stream`, via `SO_PEERCRED`.
///
/// # Arguments
/// * `stream` - the accepted connection to authenticate.
///
/// # Returns
/// The peer process's effective uid as the kernel recorded it at connect time.
///
/// # Errors
/// [`io::Error`] if `getsockopt` fails (e.g. the peer is already gone). The
/// caller treats any error as "not authenticated" and refuses (fail closed).
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;

    // SAFETY: `getsockopt` writes at most `len` bytes into `cred`, which is a
    // live, owned, correctly-aligned `libc::ucred`; `len` is initialised to its
    // exact size and passed by mutable pointer so the kernel can shorten it.
    // `stream.as_raw_fd()` is a valid open socket for the duration of this call
    // because we hold `&stream`. We read `cred` only after checking `rc == 0`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// Return the effective uid of this process.
///
/// Used by the trusted-binary guard to decide whether the helper actually holds
/// root (and therefore whether a tampered binary would be dangerous).
///
/// # Returns
/// The effective uid; `0` means the process is running as root.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, dereferences nothing and cannot fail;
    // it simply returns the caller's effective uid.
    unsafe { libc::geteuid() }
}

/// Return the real uid that owns the process `pid`, read from `/proc/<pid>`.
///
/// The `/proc/<pid>` directory is owned by the process's real uid, so its
/// ownership is the kernel's own record of who the process belongs to - not
/// anything the caller can set in a message. The helper uses this to confirm an
/// `attach_process` request names a process the *caller* owns before migrating
/// it into a cgroup (invariant 11: validate every argument, trust the kernel,
/// not the wire). No `unsafe` is needed; this is an ordinary stat.
///
/// # Arguments
/// * `pid` - the process id to look up.
///
/// # Returns
/// The real uid owning `/proc/<pid>`.
///
/// # Errors
/// [`io::Error`] if `/proc/<pid>` cannot be stat'd (e.g. the process has exited
/// or never existed). The caller treats any error as "no such process" and
/// refuses the attach (fail closed).
pub fn process_owner_uid(pid: u32) -> io::Result<u32> {
    Ok(fs::metadata(format!("/proc/{pid}"))?.uid())
}

/// Change the owning uid of `path`, leaving its group unchanged.
///
/// Used to *delegate* a sandbox cgroup's membership files to the box owner so
/// they can place their own processes in it. Only specific files are ever
/// passed here (never a limit file), so delegation never lets the owner raise
/// its own caps.
///
/// # Arguments
/// * `path` - the file or directory to re-own.
/// * `uid` - the new owning uid.
///
/// # Returns
/// `Ok(())` on success.
///
/// # Errors
/// [`io::Error`] if the path has an interior NUL or `chown` fails (e.g. not
/// permitted, or the path is gone).
pub fn chown_to_uid(path: &Path, uid: u32) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: chown reads the NUL-terminated string we own for the duration of
    // the call and writes nothing back through it. The group argument u32::MAX
    // is (gid_t)-1, which chown defines as "leave the group unchanged". The
    // return value is checked before we treat the call as successful.
    let rc = unsafe { libc::chown(c_path.as_ptr(), uid as libc::uid_t, u32::MAX as libc::gid_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
