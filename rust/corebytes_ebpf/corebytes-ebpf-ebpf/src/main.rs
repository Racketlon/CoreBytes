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
        bpf_get_current_uid_gid, gen::bpf_probe_read_user_str,
    },
    macros::{map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::TracePointContext,
};
use corebytes_ebpf_common::{ExecEvent, FILENAME_LEN};

/// Events flow to userspace through this ring buffer (256 KiB).
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Single-slot map holding the cgroup id of the sandboxed subtree to watch.
/// Key is always 0; value 0 or absent means "do not filter" (dev only).
#[map]
static TARGET_CGROUP: HashMap<u32, u64> = HashMap::with_max_entries(1, 0);

/// In the `sys_enter_execve` tracepoint record, the `const char *filename`
/// argument sits after the 8-byte common header and the 8-byte `__syscall_nr`
/// slot, i.e. at byte offset 16.
const EXECVE_FILENAME_OFFSET: usize = 16;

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

/// Minimal panic handler: a BPF program cannot unwind, so stop. In practice the
/// verifier rejects anything that could panic, so this is never reached.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
