//! The helper's local Unix-socket server (Linux).
//!
//! This is the privileged front end: it runs as root, listens on a local Unix
//! domain socket, and answers one request per connection through a
//! [`Dispatcher`]. It is the only place the helper executes a state-changing
//! operation, so the trust decision lives here and nowhere else.
//!
//! A caller is authenticated by **kernel-reported credentials** (`SO_PEERCRED`,
//! read through [`std::os::unix::net::UnixStream::peer_cred`]), never by
//! anything inside the message - a sample or a compromised client cannot forge
//! a uid (CLAUDE.md invariant 11). A caller the policy does not allow is
//! refused before the request is even parsed, so an unauthorised peer reaches
//! none of the dispatch logic. Filesystem permissions on the socket are a
//! second layer; the credential check is the gate.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use corebytes_schema::helper::{HelperResponse, Outcome};

use crate::Dispatcher;
use crate::MAX_REQUEST_BYTES;

/// Socket file mode: owner and group only (the credential check is the gate).
const SOCKET_MODE: u32 = 0o660;

/// How often the idle loop wakes to re-check for a connection.
const ACCEPT_POLL: Duration = Duration::from_millis(100);

/// Refuse to run privileged from a binary a non-root user could tamper with.
///
/// If the helper holds root (effective uid 0), a non-root-owned or
/// group/world-writable executable - or install directory - would let an
/// unprivileged attacker swap in their own code and have it run as root. This
/// guard checks the running binary and its directory and fails closed
/// (CLAUDE.md invariant 8) before the socket is ever bound. When the helper is
/// not running as root there is no privilege to steal, so the check is skipped
/// (this is what lets it run from a dev build under a normal user).
///
/// # Returns
/// `Ok(())` if not running as root, or if the binary and its directory are
/// root-owned and not writable by group or other.
///
/// # Errors
/// A message naming the first untrusted path, or a failure to resolve the
/// running binary's path.
pub fn ensure_trusted_binary() -> Result<(), String> {
    // Only meaningful when we actually hold root.
    if crate::auth::effective_uid() != 0 {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|err| format!("cannot resolve own path: {err}"))?;
    check_root_owned(&exe)?;
    if let Some(parent) = exe.parent() {
        check_root_owned(parent)?;
    }
    Ok(())
}

/// Require `path` to be owned by root and not writable by group or other.
///
/// # Arguments
/// * `path` - the file or directory to check.
///
/// # Returns
/// `Ok(())` if root-owned and not group/world-writable.
///
/// # Errors
/// A message if the metadata cannot be read, the owner is not root, or the
/// path is writable by group or other.
fn check_root_owned(path: &Path) -> Result<(), String> {
    let meta =
        std::fs::metadata(path).map_err(|err| format!("cannot stat {}: {err}", path.display()))?;
    if meta.uid() != 0 {
        return Err(format!("{} is not owned by root", path.display()));
    }
    // 0o022 = group-write | other-write. Either would let a non-root user edit
    // the binary that then runs as root.
    if meta.mode() & 0o022 != 0 {
        return Err(format!("{} is writable by group or other", path.display()));
    }
    Ok(())
}

/// Bind the listening socket, replacing any stale socket file.
///
/// # Arguments
/// * `path` - the socket path (e.g. `/run/corebytes/helper.sock`).
///
/// # Returns
/// A bound [`UnixListener`].
///
/// # Errors
/// Any I/O error binding the socket or setting its permissions. A stale socket
/// file from a previous run is removed first; its absence is not an error.
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    // Remove a leftover socket from a previous run so bind does not fail with
    // "address already in use"; a missing file is fine.
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    // Keep the socket off-limits to unrelated users as defense in depth; the
    // real authorisation is the SO_PEERCRED check in serve_connection.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}

/// Accept connections until idle, serving each through `dispatcher`.
///
/// # Arguments
/// * `listener` - the bound socket.
/// * `dispatcher` - executes authorised, validated operations.
/// * `is_allowed` - returns true for a caller uid the policy permits.
/// * `idle` - exit after this long with no connection (socket-activated
///   services should not linger); `None` runs forever.
///
/// # Returns
/// `Ok(())` on a clean idle exit.
///
/// # Errors
/// A fatal error from `accept`. A per-connection error never stops the server:
/// it is logged to stderr and the loop continues.
pub fn run(
    listener: &UnixListener,
    dispatcher: &Dispatcher,
    is_allowed: &dyn Fn(u32) -> bool,
    idle: Option<Duration>,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut last_active = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                last_active = Instant::now();
                if let Err(err) = serve_connection(stream, dispatcher, is_allowed) {
                    // One bad connection must never bring the helper down.
                    eprintln!("corebytes-helper: connection error: {err}");
                }
            }
            Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(idle) = idle {
                    if last_active.elapsed() >= idle {
                        return Ok(());
                    }
                }
                std::thread::sleep(ACCEPT_POLL);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Serve exactly one connection: authenticate, read one request, answer, close.
///
/// # Arguments
/// * `stream` - the accepted connection.
/// * `dispatcher` - executes the operation if the caller is authorised.
/// * `is_allowed` - returns true for a caller uid the policy permits.
///
/// # Returns
/// `Ok(())` once a response has been written (including a refusal).
///
/// # Errors
/// An I/O error reading the request or writing the response. A refused caller
/// or a malformed request is **not** an error - it is a normal response.
pub fn serve_connection(
    mut stream: UnixStream,
    dispatcher: &Dispatcher,
    is_allowed: &dyn Fn(u32) -> bool,
) -> std::io::Result<()> {
    // 1. Authenticate by kernel-reported credentials, never by the message.
    let uid = crate::auth::peer_uid(&stream).ok();

    // 2. Produce the response. An authorised caller's request is parsed and
    //    dispatched; everyone else gets a refusal and the request is drained
    //    (bounded, discarded, never parsed) so the caller reads the refusal
    //    instead of a connection reset.
    let response = match uid {
        Some(uid) if is_allowed(uid) => {
            // The client half-closes its write end, so we read to EOF but never
            // past the cap (one extra byte lets handle() reject an over-long
            // message instead of us silently truncating it).
            let mut buf = Vec::new();
            (&stream)
                .take(MAX_REQUEST_BYTES as u64 + 1)
                .read_to_end(&mut buf)?;
            // The authenticated uid is the delegation target for a new cgroup.
            dispatcher.handle(uid, &buf)
        }
        _ => {
            let mut discard = Vec::new();
            let _ = (&stream)
                .take(MAX_REQUEST_BYTES as u64 + 1)
                .read_to_end(&mut discard);
            HelperResponse::new(Outcome::Refused {
                operation: "authenticate".to_string(),
                reason: "caller not permitted".to_string(),
            })
        }
    };

    // 3. Log every served request (invariant 11: the privileged helper records
    //    what it was asked to do) and answer.
    log_served(uid, &response);
    write_response(&mut stream, &response)
}

/// Record one served request on stderr (journalled by the service manager).
///
/// # Arguments
/// * `uid` - the authenticated caller uid, or `None` if unknown.
/// * `response` - the outcome being returned.
fn log_served(uid: Option<u32>, response: &HelperResponse) {
    let who = uid.map_or_else(|| "unknown".to_string(), |uid| uid.to_string());
    eprintln!(
        "corebytes-helper: uid={who} {}",
        describe(&response.outcome)
    );
}

/// A one-line, input-free summary of an outcome for the command log.
fn describe(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Ok {
            operation,
            instance,
        } => format!("ok {operation} instance={instance}"),
        Outcome::Refused { operation, .. } => format!("refused {operation}"),
        Outcome::Error { code, .. } => format!("error {code:?}"),
        Outcome::Status { instances } => format!("status ({} instances)", instances.len()),
        Outcome::Version { .. } => "version".to_string(),
        Outcome::Pong => "ping".to_string(),
    }
}

/// Serialize and send one response, then shut the write half.
fn write_response(stream: &mut UnixStream, response: &HelperResponse) -> std::io::Result<()> {
    // Serializing our own type cannot fail; the fallback keeps us panic-free.
    let bytes = serde_json::to_vec(response).unwrap_or_else(|_| b"{}".to_vec());
    stream.write_all(&bytes)?;
    stream.flush()?;
    // Signal end-of-response so the client's read_to_end returns.
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::SandboxManager;
    use std::path::PathBuf;

    /// A unique temp directory (no external crate dependency).
    fn tempdir() -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "corebytes-helper-srv-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    /// Run `serve_connection` once in a thread; return (socket, cgroup root).
    fn one_shot(allow: bool) -> (PathBuf, PathBuf) {
        let dir = tempdir();
        let sock = dir.join("helper.sock");
        let cgroot = tempdir();
        let listener = bind(&sock).unwrap();
        let cgroot_for_thread = cgroot.clone();
        std::thread::spawn(move || {
            let dispatcher = Dispatcher::new(SandboxManager::new(cgroot_for_thread));
            let (stream, _) = listener.accept().unwrap();
            let is_allowed: &dyn Fn(u32) -> bool = &move |_| allow;
            serve_connection(stream, &dispatcher, is_allowed).unwrap();
        });
        (sock, cgroot)
    }

    fn round_trip(sock: &Path, request: &[u8]) -> String {
        // Give the server thread a moment to reach accept().
        let mut client = loop {
            match UnixStream::connect(sock) {
                Ok(c) => break c,
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        client.write_all(request).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn allowed_caller_is_served() {
        let (sock, _cgroot) = one_shot(true);
        let resp = round_trip(&sock, br#"{"protocol_version":1,"op":{"type":"version"}}"#);
        assert!(resp.contains("\"kind\":\"version\""), "got {resp}");
    }

    #[test]
    fn guard_skips_when_not_root() {
        // The test process is not root, so the guard must pass regardless of
        // where the test binary lives (this is what allows dev runs).
        assert!(ensure_trusted_binary().is_ok());
    }

    #[test]
    fn check_root_owned_rejects_a_user_owned_path() {
        // A file we just created is owned by us, not root, so it is untrusted.
        let dir = tempdir();
        let file = dir.join("exe");
        std::fs::write(&file, b"x").unwrap();
        assert!(check_root_owned(&file).is_err());
    }

    #[test]
    fn denied_caller_is_refused_without_executing() {
        let (sock, cgroot) = one_shot(false);
        let start = br#"{"protocol_version":1,"op":{"type":"start_sandbox",
            "instance":"run-01","limits":{"memory_bytes":1073741824,"pids":1,
            "cpu_percent":1}}}"#;
        let resp = round_trip(&sock, start);
        assert!(resp.contains("\"kind\":\"refused\""), "got {resp}");
        // Crucially, nothing was executed: no cgroup directory was created.
        assert!(
            std::fs::read_dir(&cgroot).unwrap().next().is_none(),
            "an unauthorised caller must not reach the dispatcher"
        );
    }
}
