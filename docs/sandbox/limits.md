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
