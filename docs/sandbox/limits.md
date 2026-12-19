# Sandbox: resource limits (`sandbox/linux/limits.py`)

Limits are **systemd**-owned: CoreBytes puts bwrap inside a real cgroup
scope instead of emulating rlimits by hand —

```
systemd-run --user --scope \
    -p MemorySwapMax=0 -p MemoryMax=1073741824 \
    -p TasksMax=128 -p CPUQuota=200% \
    bwrap ...
```

Each cap, from the **detonate** defaults (`POLICY_DETONATE_*`):

| Cap | Value | Why |
|---|---|---|
| `MemoryMax` | 1024 MB (1 GiB) | a dropper's worst-case arm |
| `MemorySwapMax` | 0 | no swap-in to hide the OOM staging |
| `CPUQuota` | 200 % | brute-forcing gets two cores, not thirty |
| `TasksMax` | 128 | fork-bomb rides here |
| `RuntimeMaxSec` | the policy `time_limit_s` (30 s detonate) | the hard timeout, systemd-enforced |

## Two mechanisms, strongest first

`wrap_with_limits(cmd, policy)` chooses the mechanism per run: a real
cgroup2 scope when the user manager answers, else the rlimit fallback in
the child's `preexec_fn`. The hard per-tree caps (MemoryMax / TasksMax /
CPUQuota) only exist on the cgroup path; the rlimit path is a coarse
per-process backstop and is applied for the detonate intent only.

```mermaid
flowchart TD
  W["wrap_with_limits(cmd, policy)"] --> WC{"wants_cgroup?<br/>any memory/pids/cpu cap set"}
  WC -->|no| NONE["run cmd as-is — mechanism 'none'"]
  WC -->|yes| UM{"user_manager_available?<br/>(systemd-run --user --scope probe)"}
  UM -->|yes| CG["systemd-run --user --scope --quiet<br/>-p MemorySwapMax=0<br/>-p MemoryMax=memory_mb×MiB<br/>-p TasksMax=pids_max<br/>-p CPUQuota=cpu_percent%<br/>-- bwrap … → 'cgroup2'"]
  UM -->|no| RL["mechanism 'rlimits'"]
  CG --> PX["limit_preexec(cgroup_used=True):<br/>RLIMIT_CORE=0, RLIMIT_NOFILE=4096 only"]
  RL --> PXD["limit_preexec(cgroup_used=False):<br/>+ for detonate: RLIMIT_CPU (cpu_percent of 1 core×60s),<br/>RLIMIT_FSIZE 512 MiB, RLIMIT_AS = memory_mb×MiB"]
```

Why `RLIMIT_NPROC` is never set, even for detonate: it counts per host
UID, not per sandbox, so it would fold in the analyst's own processes and
could refuse the run — a per-tree process cap genuinely needs the cgroup
path (`TasksMax`).

## Where the caps come from

Caps are stated as one of three sources:

1. **policy** (user edits, `CLAMPED` against hard ceilings that the
   resolved policy cannot exceed);
2. **detonate defaults** (`POLICY_DETONATE_*`) — the resolver uses them when
   the profile leaves a field unset or unparseable;
3. **hard ceilings** (`SANDBOX_HARD_*`) — the resolver silently clamps any
   profile value above the ceiling to the ceiling value; a user policy
   cannot authorise more brute-force than the caps allow, the panel simply
   shows the clamped number.

Why `--user` scopes instead of root/setuid: the runs should be
unprivileged — the analyst account itself is the boundary (bwrap's own
`--unshare-user` handles the namespace side); a compromised sample should
never be one `sudo` away from root memory-only realm because the sandbox
runner itself was privileged.
