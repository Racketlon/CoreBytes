"""
Resource Limits Module

Keeps a sandboxed program from eating all memory, spawning a fork bomb
or filling the disk. Two mechanisms are used, from strongest to
weakest:

    cgroup v2   through the systemd user manager. Limits are per-cgroup,
                so they cannot be tripped by the rest of the desktop.
                MemoryMax is current usage, TasksMax counts processes
                and CPUQuota is a rate instead of a budget.
    rlimits     the classic setrlimit fallback when there is no user
                manager. Only a safe subset is applied: core dumps off
                always, and a coarse CPU, file-size and virtual-memory
                (RLIMIT_AS) cap for the detonate intent only.

rlimits like RLIMIT_CPU, RLIMIT_FSIZE and RLIMIT_NPROC are deliberately
avoided for normal apps: they are cumulative or per-UID and would kill a
browser or race with other programs on the machine. RLIMIT_NPROC is never
set even for detonate: it counts per host UID rather than per sandbox, so
it would count the analyst's own processes - a per-tree process cap needs
the cgroup path, not an rlimit.
"""

import shutil
import subprocess
from collections.abc import Callable
from functools import lru_cache

from corebytes.config.constants import MIB
from corebytes.sandbox.linux.policy import Policy

try:
    import resource
except ImportError:
    # Windows has no POSIX resource module. The imported-in-any-case
    # platform packages (the sandbox handler wires both) must stay
    # import-safe everywhere, so the missing module is a None that
    # only the never-called-on-Windows limit functions would touch.
    resource = None


def user_manager_available() -> bool:
    """
    Check whether systemd-run can create a transient user scope here.

    We run /bin/true in a throw-away scope once and cache the answer, so
    the engine does not pay for a subprocess on every run.

    Returns:
        bool: True when cgroup v2 limits can be applied.

    """
    return _user_manager_available()


@lru_cache(maxsize=1)
def _user_manager_available() -> bool:
    """
    Cache the systemd-run probe result.

    Returns:
        bool: True when systemd-run works for the current user.

    """
    if not shutil.which("systemd-run"):
        return False
    try:
        result = subprocess.run(
            ["systemd-run", "--user", "--scope", "--quiet", "/bin/true"],
            capture_output=True,
            timeout=10,
        )
        return result.returncode == 0
    except OSError:
        return False


def wants_cgroup(policy: Policy) -> bool:
    """
    Report whether a policy asks for any cgroup-managed resource cap.

    Args:
        policy (Policy): The policy to inspect.

    Returns:
        bool: True when memory, process or CPU caps are set.

    """
    return bool(policy.memory_mb or policy.pids_max or policy.cpu_percent)


def wrap_with_limits(cmd: list[str], policy: Policy) -> tuple[list[str], str]:
    """
    Wrap a command in a transient cgroup scope when the policy asks for it.

    systemd-run --scope runs the command directly and forwards its exit
    status, so the engine can keep treating it as one process.

    Args:
        cmd (list[str]): The sandbox command to wrap.
        policy (Policy): The policy whose caps should be applied.

    Returns:
        tuple[list[str], str]: The wrapped command and the mechanism used,
            one of "cgroup2", "rlimits" or "none".

    """
    if not wants_cgroup(policy):
        return cmd, "none"
    if not user_manager_available():
        return cmd, "rlimits"

    properties = ["-p", "MemorySwapMax=0"]
    if policy.memory_mb:
        properties += ["-p", f"MemoryMax={policy.memory_mb * MIB}"]
    if policy.pids_max:
        properties += ["-p", f"TasksMax={policy.pids_max}"]
    if policy.cpu_percent:
        properties += ["-p", f"CPUQuota={policy.cpu_percent}%"]

    wrapped = ["systemd-run", "--user", "--scope", "--quiet", *properties, "--", *cmd]
    return wrapped, "cgroup2"


def limit_preexec(policy: Policy, cgroup_used: bool) -> Callable[[], None]:
    """
    Return a preexec function that applies the fallback rlimits.

    The function runs in the child process right before exec, which is
    the only place rlimits can be set for the program itself.

    Args:
        policy (Policy): The policy being applied.
        cgroup_used (bool): True when cgroup v2 already owns the hard
            caps, so only the safe base limits are set.

    Returns:
        Callable[[], None]: The function to pass as preexec_fn.

    Raises:
        RuntimeError: When the POSIX resource module is unavailable,
            which cannot happen on Linux (see the guarded import).

    """
    if resource is None:
        raise RuntimeError("rlimits need the POSIX resource module (Linux)")

    def apply() -> None:
        _set_limit(resource.RLIMIT_CORE, 0)
        _set_limit(resource.RLIMIT_NOFILE, 4096)
        if not cgroup_used and policy.intent == "detonate":
            if policy.cpu_percent:
                # Coarse budget: cpu_percent of one core for 60 seconds.
                _set_limit(resource.RLIMIT_CPU, max(1, policy.cpu_percent * 60 // 100))
            _set_limit(resource.RLIMIT_FSIZE, 512 * MIB)
            if policy.memory_mb:
                # Without a cgroup there is no MemoryMax, so the policy's
                # memory cap would otherwise go unenforced (finding #12).
                # RLIMIT_AS caps each process's virtual address space - a
                # per-process fallback for a memory bomb. RLIMIT_NPROC is
                # deliberately NOT set as a process cap: it counts per host
                # UID, not per sandbox, so it would count the analyst's own
                # processes and could refuse the run (bwrap fails to create
                # its namespace) or starve the desktop. A per-tree process
                # cap genuinely needs the cgroup path.
                _set_limit(resource.RLIMIT_AS, policy.memory_mb * MIB)

    return apply


def _set_limit(resource_id: int, value: int) -> None:
    """
    Set a soft and hard rlimit, ignoring limits the kernel rejects.

    Args:
        resource_id (int): A resource.RLIMIT_* constant.
        value (int): The cap to apply for both the soft and hard limit.

    """
    try:
        resource.setrlimit(resource_id, (value, value))
    except (ValueError, OSError):
        pass
