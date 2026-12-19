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

use anyhow::Context as _;
use aya::maps::{HashMap, RingBuf};
use aya::programs::TracePoint;
use aya::Ebpf;
use corebytes_ebpf_common::ExecEvent;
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

    eprintln!("corebytes-tracer: attached (execve). Ctrl-C to stop.");

    // Read events off the ring buffer. The buffer's fd is wrapped in a tokio
    // AsyncFd so we block in the runtime instead of busy-polling.
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    // AsyncFd::new/try_new are deprecated in favour of AsyncFd::register, but
    // register requires the inner type to impl AsFd (owned-fd I/O safety) and
    // aya's RingBuf currently impls only AsRawFd. Until aya exposes an AsFd,
    // new() is the available constructor; we own `ring` for the whole read loop,
    // so the aliased-raw-fd soundness caveat the deprecation warns about does
    // not arise here.
    #[allow(deprecated)]
    let mut async_fd = AsyncFd::new(ring).context("register the ring buffer fd with tokio")?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            readable = async_fd.readable_mut() => {
                let mut guard = readable?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let bytes: &[u8] = &item;
                    if bytes.len() >= size_of::<ExecEvent>() {
                        // The bytes come straight from the ring buffer and may
                        // be unaligned, so read them unaligned.
                        let event: ExecEvent =
                            unsafe { ptr::read_unaligned(bytes.as_ptr() as *const ExecEvent) };
                        emit(&event);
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
fn emit(event: &ExecEvent) {
    let line = format!(
        "CB_EXEC pid={} uid={} cgroup={} comm={} file={}",
        event.pid,
        event.uid,
        event.cgroup,
        nul_str(&event.comm),
        nul_str(&event.filename),
    );
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    // Ignore a broken pipe: if the reader went away we simply stop being read.
    let _ = writeln!(handle, "{line}");
    let _ = handle.flush();
}

/// Read a NUL-padded byte buffer as a string up to the first NUL.
fn nul_str(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("<non-utf8>")
}
