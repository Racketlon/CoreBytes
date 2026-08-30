"""
Firejail Backend

Translates a Policy into firejail command line arguments.
Firejail is SUID-based; strong profiles, widest app compatibility.
"""

from __future__ import annotations

from PoC.sandbox.policy import Policy


ESCAPE_SYSCALLS = (
    "ptrace,bpf,mount,umount2,kexec_load,kexec_file_load,init_module,"
    "finit_module,delete_module,open_by_handle_at,unshare,setns,pivot_root,"
    "keyctl,add_key,request_key,perf_event_open"
)


def build_argv(policy: Policy, binary: str, argv: list[str], preload: str | None) -> list[str]:
    """Build the full firejail command line for a policy."""
    cmd = [
        "firejail",
        "--quiet",
        "--caps.drop=all",
        "--noroot",
        "--nonewprivs",
    ]
    if policy.seccomp == "strict":
        cmd.append(f"--seccomp.drop={ESCAPE_SYSCALLS}")

    if policy.network == "none":
        cmd.append("--net=none")
    if policy.private_tmp:
        cmd.append("--private-tmp")
    if policy.private_dev:
        cmd.append("--private-dev")

    home_sandbox = "~/.local/share/corebytes-poc/home"
    cmd.append(f"--private={home_sandbox}")

    for path in policy.fs_read:
        expanded = path.replace("~", home_sandbox, 1) if path == "~" else path
        cmd += [f"--whitelist={expanded}", f"--read-only={expanded}"]
    for path in policy.fs_write:
        expanded = path
        cmd.append(f"--whitelist={expanded}")

    if preload:
        cmd.append(f"--env=LD_PRELOAD={preload}")

    return cmd + [binary] + argv
