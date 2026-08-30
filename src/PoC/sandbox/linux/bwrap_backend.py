"""
Bubblewrap Backend

Translates a Policy into bwrap command line arguments.
Rootless by design (user namespaces): no SUID, matches the
GrapheneOS principle of least privilege for the sandbox itself.

Layout strategy:
    --ro-bind / /          whole host visible but READ-ONLY
    --bind <path> <path>   explicit write exceptions from the policy
    --tmpfs /tmp           private tmp
    --unshare-all          new pid/net/ipc/uts/cgroup namespace
                           (--unshare-all implies network isolation)
"""

from __future__ import annotations

import os


from PoC.sandbox.policy import Policy


def build_argv(policy: Policy, binary: str, argv: list[str], preload: str | None) -> list[str]:
    """Build the full bwrap command line for a policy."""
    cmd = [
        "bwrap",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--dir", "/run/user",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ]

    runtime = f"/run/user/{os.getuid()}"
    if os.path.isdir(runtime):
        cmd += ["--ro-bind", runtime, runtime]

    if policy.private_dev:
        cmd += ["--tmpfs", "/dev/shm"]
    else:
        cmd += ["--dev-bind", "/dev", "/dev"]

    if policy.network == "host":
        cmd = [c for c in cmd if c != "--unshare-all"]
        cmd += ["--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try"]

    for path in policy.fs_read:
        p = str(path)
        cmd += ["--ro-bind-try", p, p]
    for path in policy.fs_write:
        p = str(path)
        cmd += ["--bind-try", p, p]

    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/home/sandbox", "TERM": "xterm-256color"}
    if preload:
        env["LD_PRELOAD"] = preload
    for key, value in env.items():
        cmd += ["--setenv", key, value]

    return cmd + [binary] + argv
