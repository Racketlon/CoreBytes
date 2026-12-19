#![forbid(unsafe_code)]
//! `corebytes-helper` executable: two modes, one small surface.
//!
//! - **default (stdin -> stdout):** read one request, write one response, and
//!   *refuse* every state-changing op. Unprivileged, used for smoke tests and
//!   as the safe default if the binary is run by hand.
//! - **`--serve` (Linux):** bind a local Unix socket and answer authorised
//!   callers through the privileged [`Dispatcher`]. This is the mode the
//!   system runs as root (via a systemd unit); it authenticates every caller
//!   by `SO_PEERCRED` and executes only the fixed menu (invariants 2, 8, 11).
//!
//! Both modes share the exact same parse/validate front door in the library.

use std::io::{Read, Write};
use std::process::ExitCode;

use corebytes_helper::{handle, MAX_REQUEST_BYTES};
use corebytes_schema::helper::Outcome;

/// Dispatch on the first argument: `--serve` starts the socket server (Linux),
/// anything else runs the one-shot stdin handler.
///
/// # Returns
/// `ExitCode::SUCCESS` on a handled request or clean server exit;
/// `ExitCode::from(2)` on an error or a misconfiguration.
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    #[cfg(unix)]
    if args.first().map(String::as_str) == Some("--serve") {
        return serve::serve(&args[1..]);
    }

    one_shot()
}

/// Read one request from stdin, write one JSON response line to stdout.
///
/// The read is bounded to one byte past [`MAX_REQUEST_BYTES`] so an over-long
/// frame is still delivered to [`handle`], which rejects it, instead of growing
/// memory without limit on a hostile pipe.
///
/// # Returns
/// `ExitCode::SUCCESS` when the request was handled (answered or deliberately
/// refused); `ExitCode::from(2)` when it was rejected as an error or could not
/// be read/written.
fn one_shot() -> ExitCode {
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

/// The `--serve` mode: the privileged local socket server (Linux only).
#[cfg(unix)]
mod serve {
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::time::Duration;

    use corebytes_helper::sandbox::{SandboxManager, DEFAULT_CGROUP_ROOT};
    use corebytes_helper::{server, Dispatcher};

    /// Validated configuration for the socket server.
    struct ServeConfig {
        /// The socket to bind (e.g. `/run/corebytes/helper.sock`).
        socket: PathBuf,
        /// The caller uids permitted to issue operations.
        allow_uids: Vec<u32>,
        /// The delegated cgroup v2 base to manage instances under.
        cgroup_root: PathBuf,
        /// Exit after this long idle; `None` runs forever.
        idle: Option<Duration>,
    }

    /// Parse, bind and run the server.
    ///
    /// # Arguments
    /// * `args` - the arguments after `--serve`.
    ///
    /// # Returns
    /// `ExitCode::SUCCESS` on a clean idle exit; `ExitCode::from(2)` on a
    /// configuration error, a bind failure or a fatal server error (fail
    /// closed: a misconfigured server never starts permitting everyone).
    pub fn serve(args: &[String]) -> ExitCode {
        let config = match parse_serve_args(args) {
            Ok(config) => config,
            Err(msg) => {
                eprintln!("corebytes-helper --serve: {msg}");
                return ExitCode::from(2);
            }
        };

        // Refuse to run privileged from a binary a non-root user could swap out
        // (fail closed before we bind or touch any state).
        if let Err(msg) = server::ensure_trusted_binary() {
            eprintln!("corebytes-helper --serve: untrusted binary: {msg}");
            return ExitCode::from(2);
        }

        let listener = match server::bind(&config.socket) {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!(
                    "corebytes-helper --serve: cannot bind {}: {err}",
                    config.socket.display()
                );
                return ExitCode::from(2);
            }
        };

        let dispatcher = Dispatcher::new(SandboxManager::new(config.cgroup_root));
        // The allowlist is captured by value; the gate compares the kernel uid.
        let allowed = config.allow_uids;
        let is_allowed = move |uid: u32| allowed.contains(&uid);

        match server::run(&listener, &dispatcher, &is_allowed, config.idle) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("corebytes-helper --serve: server error: {err}");
                ExitCode::from(2)
            }
        }
    }

    /// Parse the `--serve` arguments, failing closed on anything unexpected.
    ///
    /// Required: `--socket <path>` and at least one `--allow-uid <uid[,uid]>`.
    /// Optional: `--cgroup-root <path>` (defaults to [`DEFAULT_CGROUP_ROOT`])
    /// and `--idle-secs <n>`.
    ///
    /// # Arguments
    /// * `args` - the arguments after `--serve`.
    ///
    /// # Returns
    /// A validated [`ServeConfig`].
    ///
    /// # Errors
    /// A human-readable message for a missing/duplicate/unknown flag, a bad uid
    /// or a bad idle value, or an empty allowlist (which would permit no one and
    /// is treated as misconfiguration, not as "allow all").
    fn parse_serve_args(args: &[String]) -> Result<ServeConfig, String> {
        let mut socket: Option<PathBuf> = None;
        let mut allow_uids: Vec<u32> = Vec::new();
        let mut cgroup_root = PathBuf::from(DEFAULT_CGROUP_ROOT);
        let mut idle: Option<Duration> = None;

        let mut it = args.iter();
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "--socket" => socket = Some(PathBuf::from(value(&mut it, "--socket")?)),
                "--allow-uid" => {
                    for part in value(&mut it, "--allow-uid")?.split(',') {
                        let uid = part
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| format!("invalid uid: {part}"))?;
                        allow_uids.push(uid);
                    }
                }
                "--cgroup-root" => cgroup_root = PathBuf::from(value(&mut it, "--cgroup-root")?),
                "--idle-secs" => {
                    let secs = value(&mut it, "--idle-secs")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --idle-secs".to_string())?;
                    idle = Some(Duration::from_secs(secs));
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        let socket = socket.ok_or("missing --socket")?;
        if allow_uids.is_empty() {
            return Err(
                "missing --allow-uid (refusing to start a server that permits no caller)".into(),
            );
        }
        Ok(ServeConfig {
            socket,
            allow_uids,
            cgroup_root,
            idle,
        })
    }

    /// Take the value following a flag, or report that it is missing.
    fn value<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, String> {
        it.next()
            .cloned()
            .ok_or_else(|| format!("{flag} needs a value"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn args(parts: &[&str]) -> Vec<String> {
            parts.iter().map(|s| s.to_string()).collect()
        }

        #[test]
        fn parses_a_full_config() {
            let config = parse_serve_args(&args(&[
                "--socket",
                "/run/corebytes/helper.sock",
                "--allow-uid",
                "1000,1001",
                "--cgroup-root",
                "/sys/fs/cgroup/test.slice",
                "--idle-secs",
                "30",
            ]))
            .unwrap();
            assert_eq!(config.socket, PathBuf::from("/run/corebytes/helper.sock"));
            assert_eq!(config.allow_uids, vec![1000, 1001]);
            assert_eq!(
                config.cgroup_root,
                PathBuf::from("/sys/fs/cgroup/test.slice")
            );
            assert_eq!(config.idle, Some(Duration::from_secs(30)));
        }

        #[test]
        fn defaults_the_cgroup_root() {
            let config =
                parse_serve_args(&args(&["--socket", "/s", "--allow-uid", "1000"])).unwrap();
            assert_eq!(config.cgroup_root, PathBuf::from(DEFAULT_CGROUP_ROOT));
            assert_eq!(config.idle, None);
        }

        #[test]
        fn requires_socket_and_allowlist() {
            assert!(parse_serve_args(&args(&["--allow-uid", "1000"])).is_err());
            assert!(parse_serve_args(&args(&["--socket", "/s"])).is_err());
        }

        #[test]
        fn rejects_an_unknown_flag_and_a_bad_uid() {
            assert!(parse_serve_args(&args(&["--bogus"])).is_err());
            assert!(parse_serve_args(&args(&["--socket", "/s", "--allow-uid", "root"])).is_err());
        }
    }
}
