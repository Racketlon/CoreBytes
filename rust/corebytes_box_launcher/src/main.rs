//! Minimal-environment box launcher (Windows detonation stack).
//!
//! # Why this exists
//!
//! Sandboxie isolates the filesystem, registry and kernel objects, but a boxed
//! process's *environment* is not something CoreBytes can fully control from the
//! launching [`std::process::Command`]: Sandboxie rebuilds a boxed process's
//! environment from the registry (`HKLM` and `HKCU\Environment`: `PATH`, `TEMP`,
//! and any user-defined variables), and that injection happens for the process
//! Sandboxie launches directly. On an analyst's machine those registry values
//! routinely name the analyst's home (`C:\Users\<name>\...` tool directories,
//! `OneDrive`, `PSModulePath`), so a sample launched directly would still read
//! the operator's identity from its own environment -- the Windows cousin of the
//! Linux `/proc/1/environ` identity residual.
//!
//! The registry rebuild, however, applies only to the *directly launched*
//! process. A child that this launcher spawns with an **explicit** environment
//! block (via [`Command::env_clear`] + [`Command::env`]) receives exactly that
//! block and nothing else -- no registry injection. So CoreBytes launches *this*
//! binary into the box (Sandboxie rebuilds *our* environment, which we discard),
//! and we re-exec the real sample with only the identity-free variables CoreBytes
//! passes us on the command line. This is the Windows equivalent of the Linux
//! `--clearenv` + curated `--setenv` the bubblewrap backend uses.
//!
//! # Contract (why the env comes in on argv, not the environment)
//!
//! Our own environment is the one Sandboxie rebuilt from the registry -- the
//! dirty one we must *not* propagate -- so we cannot read the intended values
//! from it. Sandboxie does **not** rewrite a process's command line, so CoreBytes
//! hands us the scrubbed environment as `--set NAME=VALUE` arguments. The policy
//! (which variables, which values) lives once in CoreBytes'
//! `sandbox/windows/spawn_env.py`; this launcher is a fixed, dumb mechanism:
//! clear everything, set exactly what was passed, run exactly the program that
//! was passed. It never consults its own environment, never invokes a shell, and
//! never adds a variable of its own.
//!
//! ```text
//! cb_box_launcher --set NAME=VALUE [--set NAME=VALUE ...] -- <program> [args ...]
//! ```
//!
//! Exit status mirrors the sample's. Usage/launch errors use dedicated codes so a
//! failure here is never silently read as a clean sample run (fail closed).

#![forbid(unsafe_code)]

use std::process::{exit, Command};

/// Exit code when the command line does not parse (missing `--`, no program, or
/// a malformed `--set`). Distinct from any plausible sample exit code so the
/// caller can tell a launcher misuse from a sample result.
const EXIT_USAGE: i32 = 100;

/// Exit code when the sample could not be spawned at all (e.g. the box denied
/// execution). Fail closed: this is a launch failure, never a clean run.
const EXIT_SPAWN_FAILED: i32 = 101;

/// Exit code used when the sample ran but was terminated by a signal / had no
/// numeric exit code of its own.
const EXIT_NO_CODE: i32 = 102;

/// Parsed command line: the environment to set and the program to run.
///
/// `env` is the exact, complete set of variables the sample should see -- the
/// launcher clears everything else first, so whatever is not in `env` is absent.
#[derive(Debug)]
struct Invocation {
    /// `(name, value)` pairs to set after clearing the environment. Order is
    /// preserved but irrelevant; names are not deduplicated (the caller controls
    /// them and a later `--set` would simply override an earlier one via `env`).
    env: Vec<(String, String)>,
    /// The program to execute (the sample, or a helper the caller chose).
    program: String,
    /// Arguments passed to the program, verbatim.
    args: Vec<String>,
}

/// Parse `--set NAME=VALUE ... -- program [args...]` into an [`Invocation`].
///
/// Summary:
///     Walk the arguments, collecting `--set NAME=VALUE` pairs until the `--`
///     separator, after which the first token is the program and the rest are
///     its arguments. `VALUE` may be empty and may itself contain `=` (only the
///     first `=` splits the pair); `NAME` may not be empty.
///
/// Args:
///     argv: The process arguments *excluding* argv[0].
///
/// Returns:
///     `Ok(Invocation)` on a well-formed command line; `Err(message)` describing
///     the first problem otherwise (missing `--`, missing program, or a `--set`
///     without a valid `NAME=VALUE`).
fn parse(argv: Vec<String>) -> Result<Invocation, String> {
    let mut env: Vec<(String, String)> = Vec::new();
    let mut it = argv.into_iter();
    loop {
        let token = match it.next() {
            Some(t) => t,
            // Reached the end without ever seeing `--`: no program to run.
            None => return Err("missing '--' separator before the program".into()),
        };
        if token == "--" {
            break;
        }
        if token != "--set" {
            return Err(format!(
                "unexpected argument {token:?}, expected --set or --"
            ));
        }
        let pair = it
            .next()
            .ok_or_else(|| "--set with no NAME=VALUE".to_string())?;
        // Split on the FIRST '=' only: values may contain '=' (a PATH never
        // does, but we do not want to depend on that).
        let eq = pair
            .find('=')
            .ok_or_else(|| format!("--set {pair:?} is not NAME=VALUE"))?;
        let name = pair[..eq].to_string();
        if name.is_empty() {
            return Err(format!("--set {pair:?} has an empty NAME"));
        }
        let value = pair[eq + 1..].to_string();
        env.push((name, value));
    }
    let program = it
        .next()
        .ok_or_else(|| "no program after '--'".to_string())?;
    let args: Vec<String> = it.collect();
    Ok(Invocation { env, program, args })
}

/// Entry point: parse, run the program with the scrubbed environment, mirror its
/// exit code.
///
/// Summary:
///     Clears the inherited (Sandboxie-rebuilt, identity-bearing) environment and
///     spawns the requested program with only the passed variables, then exits
///     with the program's own exit code. Any parse or spawn failure exits with a
///     dedicated non-zero code so it is never mistaken for a clean sample run.
fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let inv = match parse(argv) {
        Ok(inv) => inv,
        Err(msg) => {
            eprintln!("cb_box_launcher: {msg}");
            exit(EXIT_USAGE);
        }
    };

    let mut cmd = Command::new(&inv.program);
    cmd.args(&inv.args);
    // Discard the environment Sandboxie rebuilt for us (it carries the analyst's
    // registry PATH/OneDrive/etc.) and install only what the caller passed.
    cmd.env_clear();
    for (name, value) in &inv.env {
        cmd.env(name, value);
    }

    match cmd.status() {
        Ok(status) => exit(status.code().unwrap_or(EXIT_NO_CODE)),
        Err(e) => {
            eprintln!("cb_box_launcher: failed to spawn {:?}: {e}", inv.program);
            exit(EXIT_SPAWN_FAILED);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_and_program() {
        let inv = parse(vec![
            "--set".into(),
            "SystemRoot=C:\\Windows".into(),
            "--set".into(),
            "PATH=C:\\Windows\\system32".into(),
            "--".into(),
            "C:\\s\\sample.exe".into(),
            "arg1".into(),
        ])
        .expect("should parse");
        assert_eq!(
            inv.env,
            vec![
                ("SystemRoot".to_string(), "C:\\Windows".to_string()),
                ("PATH".to_string(), "C:\\Windows\\system32".to_string()),
            ]
        );
        assert_eq!(inv.program, "C:\\s\\sample.exe");
        assert_eq!(inv.args, vec!["arg1".to_string()]);
    }

    #[test]
    fn value_may_be_empty_and_contain_equals() {
        let inv = parse(vec![
            "--set".into(),
            "K=a=b=c".into(),
            "--set".into(),
            "E=".into(),
            "--".into(),
            "p".into(),
        ])
        .expect("should parse");
        assert_eq!(inv.env[0], ("K".to_string(), "a=b=c".to_string()));
        assert_eq!(inv.env[1], ("E".to_string(), String::new()));
    }

    #[test]
    fn empty_name_is_rejected() {
        let err = parse(vec![
            "--set".into(),
            "=value".into(),
            "--".into(),
            "p".into(),
        ])
        .expect_err("empty name must be rejected");
        assert!(err.contains("empty NAME"), "got: {err}");
    }

    #[test]
    fn missing_separator_is_rejected() {
        let err =
            parse(vec!["--set".into(), "A=b".into()]).expect_err("missing -- must be rejected");
        assert!(err.contains("missing '--'"), "got: {err}");
    }

    #[test]
    fn missing_program_is_rejected() {
        let err = parse(vec!["--".into()]).expect_err("missing program must be rejected");
        assert!(err.contains("no program"), "got: {err}");
    }

    #[test]
    fn set_without_pair_is_rejected() {
        let err = parse(vec![
            "--set".into(),
            "noequals".into(),
            "--".into(),
            "p".into(),
        ])
        .expect_err("malformed --set must be rejected");
        assert!(err.contains("NAME=VALUE"), "got: {err}");
    }
}
