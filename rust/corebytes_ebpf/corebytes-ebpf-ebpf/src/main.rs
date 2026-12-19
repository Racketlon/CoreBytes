//! CoreBytes kernel-side tracer programs.
//!
//! Phase 4 kernel-level tracer (TODO.md). These run in-kernel and emit *facts*
//! into a ring buffer for the userspace reader; they decide nothing. The first
//! probe watches `execve`, the single event a shell or a privilege-escalation
//! tool cannot avoid -- and reads it from the kernel, where a sample cannot
//! forge or hide it the way it can rewrite its own stdout (invariant 3).
//!
//! Scope: events are emitted only for tasks in the sandboxed cgroup subtree.
//! The userspace loader writes that cgroup id into `TARGET_CGROUP`; a 0 (or an
//! unset map) means "unfiltered", used only in host dev tests, never in a real
//! detonation where the helper always passes the box's cgroup.
#![no_std]
#![no_main]

use aya_ebpf::{
    cty::c_void,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_probe_read_user, gen::bpf_probe_read_user_str,
    },
    macros::{map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::TracePointContext,
};
use corebytes_ebpf_common::{
    ConnectEvent, ExecEvent, NsEvent, COMM_LEN, FILENAME_LEN, NS_OP_SETNS, NS_OP_UNSHARE,
};

/// Exec events flow to userspace through this ring buffer (256 KiB).
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Outbound connect events flow through a second ring buffer (256 KiB).
#[map]
static CONNECT_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Namespace-manipulation events (unshare/setns) flow through a third ring
/// buffer. These syscalls are rare, so a small buffer is plenty.
#[map]
static NS_EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

/// Single-slot map holding the cgroup id of the sandboxed subtree to watch.
/// Key is always 0; value 0 or absent means "do not filter" (dev only).
#[map]
static TARGET_CGROUP: HashMap<u32, u64> = HashMap::with_max_entries(1, 0);

/// In the `sys_enter_execve` tracepoint record, the `const char *filename`
/// argument sits after the 8-byte common header and the 8-byte `__syscall_nr`
/// slot, i.e. at byte offset 16.
const EXECVE_FILENAME_OFFSET: usize = 16;

/// In `sys_enter_connect` the args follow the same 16-byte header: `int fd` at
/// 16, `struct sockaddr *uservaddr` at 24, `int addrlen` at 32. We read the
/// sockaddr pointer at offset 24.
const CONNECT_SOCKADDR_OFFSET: usize = 24;

/// sockaddr layout we read from user memory: `sa_family` (u16) at 0; for
/// AF_INET the port (be16) at 2 and the 4-byte address at 4; for AF_INET6 the
/// port (be16) at 2 and the 16-byte address at 8.
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCKADDR_PORT_OFFSET: usize = 2;
const SOCKADDR_IN_ADDR_OFFSET: usize = 4;
const SOCKADDR_IN6_ADDR_OFFSET: usize = 8;

/// In `sys_enter_unshare` the one arg follows the 16-byte header: `unsigned long
/// unshare_flags` at offset 16.
const UNSHARE_FLAGS_OFFSET: usize = 16;
/// In `sys_enter_setns`: `int fd` at 16, `int flags` (the nstype) at 24.
const SETNS_FLAGS_OFFSET: usize = 24;

/// Tracepoint handler for `syscalls:sys_enter_execve`.
///
/// Returns 0 always (a tracepoint's return value is ignored); errors are
/// swallowed so a single unreadable event never disturbs the traced process.
#[tracepoint]
pub fn execve(ctx: TracePointContext) -> u32 {
    let _ = try_execve(&ctx);
    0
}

/// Fill one [`ExecEvent`] and submit it, unless the task is outside the
/// sandboxed cgroup or the ring buffer is full.
fn try_execve(ctx: &TracePointContext) -> Result<(), i64> {
    // Scope to the sandboxed cgroup subtree. Unset / 0 = unfiltered (dev only).
    let target = unsafe { TARGET_CGROUP.get(&0).copied() }.unwrap_or(0);
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    if target != 0 && cgroup != target {
        return Ok(());
    }

    // Reserve space in the ring buffer; drop the event if it is full rather
    // than block the traced task.
    let mut entry = match EVENTS.reserve::<ExecEvent>(0) {
        Some(entry) => entry,
        None => return Ok(()),
    };
    let event = entry.as_mut_ptr();

    unsafe {
        (*event).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*event).uid = bpf_get_current_uid_gid() as u32;
        (*event).cgroup = cgroup;
        (*event).comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

        // The record holds a `const char *filename` at EXECVE_FILENAME_OFFSET;
        // read that pointer, then copy the string it points at from user
        // memory. On any failure leave an empty string rather than submit
        // uninitialised bytes (fail closed).
        (*event).filename = [0u8; FILENAME_LEN];
        match ctx.read_at::<*const u8>(EXECVE_FILENAME_OFFSET) {
            Ok(filename_ptr) => {
                let ret = bpf_probe_read_user_str(
                    (*event).filename.as_mut_ptr() as *mut c_void,
                    FILENAME_LEN as u32,
                    filename_ptr as *const c_void,
                );
                if ret < 0 {
                    (*event).filename[0] = 0;
                }
            }
            Err(_) => {
                (*event).filename[0] = 0;
            }
        }
    }

    entry.submit(0);
    Ok(())
}

/// Tracepoint handler for `syscalls:sys_enter_connect`.
///
/// Emits one [`ConnectEvent`] per outbound IP connection from the sandboxed
/// tree. Returns 0 always; errors are swallowed so one unreadable sockaddr
/// never disturbs the traced process.
#[tracepoint]
pub fn connect(ctx: TracePointContext) -> u32 {
    let _ = try_connect(&ctx);
    0
}

/// Fill one [`ConnectEvent`] and submit it, unless the task is outside the
/// sandboxed cgroup, the address family is not IP, or the sockaddr cannot be
/// read (fail closed: a half-read connection is dropped, never half-emitted).
fn try_connect(ctx: &TracePointContext) -> Result<(), i64> {
    // Scope to the sandboxed cgroup subtree. Unset / 0 = unfiltered (dev only).
    let target = unsafe { TARGET_CGROUP.get(&0).copied() }.unwrap_or(0);
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    if target != 0 && cgroup != target {
        return Ok(());
    }

    // The record holds a `struct sockaddr *` at CONNECT_SOCKADDR_OFFSET.
    let addr_ptr = match unsafe { ctx.read_at::<*const u8>(CONNECT_SOCKADDR_OFFSET) } {
        Ok(p) if !p.is_null() => p,
        // No address or an unreadable record: nothing to emit.
        _ => return Ok(()),
    };

    // Read the address family first; only IPv4/IPv6 are emitted, so a UNIX or
    // netlink socket never reserves a ring slot.
    let family: u16 = match unsafe { bpf_probe_read_user(addr_ptr as *const u16) } {
        Ok(f) => f,
        Err(_) => return Ok(()),
    };
    if family != AF_INET && family != AF_INET6 {
        return Ok(());
    }

    let mut entry = match CONNECT_EVENTS.reserve::<ConnectEvent>(0) {
        Some(entry) => entry,
        None => return Ok(()),
    };
    let event = entry.as_mut_ptr();

    unsafe {
        (*event).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*event).uid = bpf_get_current_uid_gid() as u32;
        (*event).cgroup = cgroup;
        (*event).comm = bpf_get_current_comm().unwrap_or([0u8; COMM_LEN]);
        (*event).family = family;

        // Port sits at the same offset for both families; stored big-endian in
        // the sockaddr, carried host-order in the event.
        let port_be: u16 =
            bpf_probe_read_user(addr_ptr.add(SOCKADDR_PORT_OFFSET) as *const u16).unwrap_or(0);
        (*event).dport = u16::from_be(port_be);

        // Fixed-size address reads keep the verifier happy. Build the 16-byte
        // field in a local first, then store it in one write (avoids taking a
        // reference to a field behind the raw event pointer). On a read error
        // the address stays zeroed rather than submit stale bytes.
        let mut addr = [0u8; 16];
        if family == AF_INET {
            if let Ok(v4) =
                bpf_probe_read_user(addr_ptr.add(SOCKADDR_IN_ADDR_OFFSET) as *const [u8; 4])
            {
                addr[..4].copy_from_slice(&v4);
            }
        } else if let Ok(v6) =
            bpf_probe_read_user(addr_ptr.add(SOCKADDR_IN6_ADDR_OFFSET) as *const [u8; 16])
        {
            addr = v6;
        }
        (*event).addr = addr;
    }

    entry.submit(0);
    Ok(())
}

/// Tracepoint handler for `syscalls:sys_enter_unshare`.
///
/// Emits one [`NsEvent`] for a process creating new namespaces. Returns 0
/// always; a failed read is swallowed so it never disturbs the traced process.
#[tracepoint]
pub fn unshare(ctx: TracePointContext) -> u32 {
    // unshare's flags are an `unsigned long`, read as u64.
    let flags = unsafe { ctx.read_at::<u64>(UNSHARE_FLAGS_OFFSET) }.unwrap_or(0);
    let _ = emit_ns(NS_OP_UNSHARE, flags);
    0
}

/// Tracepoint handler for `syscalls:sys_enter_setns`.
///
/// Emits one [`NsEvent`] for a process joining an existing namespace (the shape
/// of an `nsenter` container-escape attempt). Returns 0 always.
#[tracepoint]
pub fn setns(ctx: TracePointContext) -> u32 {
    // setns's nstype is an `int`; read 4 bytes and widen.
    let nstype = unsafe { ctx.read_at::<u32>(SETNS_FLAGS_OFFSET) }.unwrap_or(0);
    let _ = emit_ns(NS_OP_SETNS, nstype as u64);
    0
}

/// Fill one [`NsEvent`] and submit it, unless the task is outside the sandboxed
/// cgroup or the ring buffer is full. Shared by the unshare and setns probes;
/// the caller has already read the syscall's flags from its own record.
fn emit_ns(op: u32, flags: u64) -> Result<(), i64> {
    // Scope to the sandboxed cgroup subtree. Unset / 0 = unfiltered (dev only).
    let target = unsafe { TARGET_CGROUP.get(&0).copied() }.unwrap_or(0);
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    if target != 0 && cgroup != target {
        return Ok(());
    }

    let mut entry = match NS_EVENTS.reserve::<NsEvent>(0) {
        Some(entry) => entry,
        None => return Ok(()),
    };
    let event = entry.as_mut_ptr();
    unsafe {
        (*event).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*event).uid = bpf_get_current_uid_gid() as u32;
        (*event).cgroup = cgroup;
        (*event).comm = bpf_get_current_comm().unwrap_or([0u8; COMM_LEN]);
        (*event).op = op;
        (*event).flags = flags;
    }
    entry.submit(0);
    Ok(())
}

/// Minimal panic handler: a BPF program cannot unwind, so stop. In practice the
/// verifier rejects anything that could panic, so this is never reached.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
