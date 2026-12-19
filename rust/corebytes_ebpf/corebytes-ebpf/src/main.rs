//! CoreBytes eBPF tracer -- userspace loader and reader.
//!
//! Loads the compiled-in BPF object, attaches the execve tracepoint, optionally
//! scopes it to a sandboxed cgroup, and prints one trusted-marker line per
//! event on stdout for the Python monitoring layer to scan. It is a reader, not
//! a decider: it never computes a verdict or sets a marker on its own initiative
//! (CLAUDE.md invariant 9). Run as root (or with CAP_BPF + CAP_PERFMON); in a
//! real detonation the privileged helper launches it (invariant 11).
//!
//! Usage:
//!   corebytes-tracer                       # unfiltered (dev/testing only)
//!   COREBYTES_TARGET_CGROUP=<id> corebytes-tracer   # only the sandboxed tree

use std::io::Write as _;
use std::mem::size_of;
use std::ptr;

use std::net::Ipv6Addr;

use anyhow::Context as _;
use aya::maps::{HashMap, RingBuf};
use aya::programs::TracePoint;
use aya::Ebpf;
use corebytes_ebpf_common::{ConnectEvent, ExecEvent, NsEvent, NS_OP_SETNS, NS_OP_UNSHARE};
use tokio::io::unix::AsyncFd;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    // The BPF ELF built by build.rs for the bpfel-unknown-none target.
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/corebytes-tracer-bpf"
    )))
    .context("load the compiled BPF object")?;

    // Scope to the sandboxed cgroup subtree when the helper passes its id.
    // Absent means unfiltered -- dev/testing only; never a real detonation,
    // where the helper always supplies the box's cgroup (invariant: events only
    // for the sandboxed process tree).
    if let Ok(raw) = std::env::var("COREBYTES_TARGET_CGROUP") {
        let cgroup_id: u64 = raw
            .parse()
            .context("COREBYTES_TARGET_CGROUP must be a u64 cgroup id")?;
        let mut target: HashMap<_, u32, u64> = HashMap::try_from(
            ebpf.map_mut("TARGET_CGROUP")
                .context("TARGET_CGROUP map missing")?,
        )?;
        target
            .insert(0, cgroup_id, 0)
            .context("write the target cgroup id")?;
    }

    // Load (verifier runs here) and attach the execve tracepoint.
    let program: &mut TracePoint = ebpf
        .program_mut("execve")
        .context("execve program missing from the object")?
        .try_into()?;
    program.load().context("the verifier rejected execve")?;
    program
        .attach("syscalls", "sys_enter_execve")
        .context("attach to syscalls:sys_enter_execve")?;

    // Attach the connect tracepoint too, so outbound connections (C2 beacons,
    // reverse shells, exfil, pivots) are observed, not just execs.
    let connect: &mut TracePoint = ebpf
        .program_mut("connect")
        .context("connect program missing from the object")?
        .try_into()?;
    connect.load().context("the verifier rejected connect")?;
    connect
        .attach("syscalls", "sys_enter_connect")
        .context("attach to syscalls:sys_enter_connect")?;

    // Attach the namespace-manipulation tracepoints (unshare, setns): the box's
    // own bwrap creates its namespaces once at startup, so any *other* process
    // creating or joining a namespace inside the box is a kernel-escape attempt.
    for (name, group, event) in [
        ("unshare", "syscalls", "sys_enter_unshare"),
        ("setns", "syscalls", "sys_enter_setns"),
    ] {
        let prog: &mut TracePoint = ebpf
            .program_mut(name)
            .with_context(|| format!("{name} program missing from the object"))?
            .try_into()?;
        prog.load()
            .with_context(|| format!("the verifier rejected {name}"))?;
        prog.attach(group, event)
            .with_context(|| format!("attach to {group}:{event}"))?;
    }

    eprintln!("corebytes-tracer: attached (execve, connect, unshare, setns). Ctrl-C to stop.");

    // Each probe has its own ring buffer; wrap both fds in tokio AsyncFd so we
    // block in the runtime instead of busy-polling, and select across them.
    let exec_ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    let conn_ring = RingBuf::try_from(
        ebpf.take_map("CONNECT_EVENTS")
            .context("CONNECT_EVENTS map missing")?,
    )?;
    let ns_ring = RingBuf::try_from(
        ebpf.take_map("NS_EVENTS")
            .context("NS_EVENTS map missing")?,
    )?;
    // AsyncFd::new/try_new are deprecated in favour of AsyncFd::register, but
    // register requires the inner type to impl AsFd (owned-fd I/O safety) and
    // aya's RingBuf currently impls only AsRawFd. Until aya exposes an AsFd,
    // new() is the available constructor; we own each ring for the whole read
    // loop, so the aliased-raw-fd caveat the deprecation warns about does not
    // arise here.
    #[allow(deprecated)]
    let mut exec_fd = AsyncFd::new(exec_ring).context("register the exec ring fd with tokio")?;
    #[allow(deprecated)]
    let mut conn_fd = AsyncFd::new(conn_ring).context("register the connect ring fd with tokio")?;
    #[allow(deprecated)]
    let mut ns_fd = AsyncFd::new(ns_ring).context("register the ns ring fd with tokio")?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            readable = exec_fd.readable_mut() => {
                let mut guard = readable?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let bytes: &[u8] = &item;
                    if bytes.len() >= size_of::<ExecEvent>() {
                        // The bytes come straight from the ring buffer and may
                        // be unaligned, so read them unaligned.
                        let event: ExecEvent =
                            unsafe { ptr::read_unaligned(bytes.as_ptr() as *const ExecEvent) };
                        emit_exec(&event);
                    }
                }
                guard.clear_ready();
            }
            readable = conn_fd.readable_mut() => {
                let mut guard = readable?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let bytes: &[u8] = &item;
                    if bytes.len() >= size_of::<ConnectEvent>() {
                        let event: ConnectEvent =
                            unsafe { ptr::read_unaligned(bytes.as_ptr() as *const ConnectEvent) };
                        emit_connect(&event);
                    }
                }
                guard.clear_ready();
            }
            readable = ns_fd.readable_mut() => {
                let mut guard = readable?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let bytes: &[u8] = &item;
                    if bytes.len() >= size_of::<NsEvent>() {
                        let event: NsEvent =
                            unsafe { ptr::read_unaligned(bytes.as_ptr() as *const NsEvent) };
                        emit_ns(&event);
                    }
                }
                guard.clear_ready();
            }
        }
    }

    eprintln!("corebytes-tracer: stopped.");
    Ok(())
}

/// Print one trusted-marker line for an exec event and flush it, so the Python
/// monitor sees events live instead of in a buffered burst. `CB_EXEC` is OUR
/// marker: written by the kernel tracer, never by the sample (invariant 3).
fn emit_exec(event: &ExecEvent) {
    let line = format!(
        "CB_EXEC pid={} uid={} cgroup={} comm={} file={}",
        event.pid,
        event.uid,
        event.cgroup,
        nul_str(&event.comm),
        nul_str(&event.filename),
    );
    print_line(&line);
}

/// Print one trusted-marker line for an outbound connection and flush it.
/// `CB_CONNECT` is OUR marker, like `CB_EXEC` (invariant 3).
fn emit_connect(event: &ConnectEvent) {
    let line = format!(
        "CB_CONNECT pid={} uid={} cgroup={} comm={} dst={} dport={}",
        event.pid,
        event.uid,
        event.cgroup,
        nul_str(&event.comm),
        fmt_addr(event.family, &event.addr),
        event.dport,
    );
    print_line(&line);
}

/// Print one trusted-marker line for a namespace-manipulation event and flush
/// it. `CB_NS` is OUR marker, like `CB_EXEC` (invariant 3). The flags are
/// decoded to namespace names so the Python rule can match `ns=...user...`
/// instead of testing a raw hex bitmask.
fn emit_ns(event: &NsEvent) {
    let op = match event.op {
        NS_OP_UNSHARE => "unshare",
        NS_OP_SETNS => "setns",
        _ => "unknown",
    };
    let line = format!(
        "CB_NS pid={} uid={} cgroup={} comm={} op={} ns={} flags=0x{:x}",
        event.pid,
        event.uid,
        event.cgroup,
        nul_str(&event.comm),
        op,
        ns_names(event.flags),
        event.flags,
    );
    print_line(&line);
}

/// Decode the `CLONE_NEW*` bits of an unshare/setns flags word into a
/// comma-separated list of namespace names (empty string when none are set,
/// e.g. a bare `setns` with `nstype=0` that joins whatever the fd refers to).
fn ns_names(flags: u64) -> String {
    // (bit, name) pairs, from include/uapi/linux/sched.h. `mnt` mirrors the
    // kernel's CLONE_NEWNS (the mount namespace).
    const BITS: [(u64, &str); 8] = [
        (0x0000_0080, "time"),
        (0x0002_0000, "mnt"),
        (0x0200_0000, "cgroup"),
        (0x0400_0000, "uts"),
        (0x0800_0000, "ipc"),
        (0x1000_0000, "user"),
        (0x2000_0000, "pid"),
        (0x4000_0000, "net"),
    ];
    let mut names = String::new();
    for (bit, name) in BITS {
        if flags & bit != 0 {
            if !names.is_empty() {
                names.push(',');
            }
            names.push_str(name);
        }
    }
    names
}

/// Format the destination address for the family: dotted-quad for IPv4 (2),
/// standard form for IPv6 (10), otherwise a placeholder.
fn fmt_addr(family: u16, addr: &[u8; 16]) -> String {
    match family {
        2 => format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3]),
        10 => Ipv6Addr::from(*addr).to_string(),
        _ => "unknown".to_string(),
    }
}

/// Write one line to stdout and flush it; ignore a broken pipe (the reader went
/// away, so we simply stop being read).
fn print_line(line: &str) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{line}");
    let _ = handle.flush();
}

/// Read a NUL-padded byte buffer as a string up to the first NUL.
fn nul_str(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("<non-utf8>")
}
