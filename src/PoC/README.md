# CoreBytes PoC — Policy Sandbox Engine

**Proof-of-Concept workspace for the GrapheneOS-style sandboxing layer.**
Everything in this folder is experimental reference code — the real
implementation stays in `corebytes/` (owned by the project author).

## Idea

One **declarative policy manifest** (TOML) describes what an application may
do. One **engine** translates it into platform sandbox primitives. This is
the same architectural principle GrapheneOS uses: permissions are visible
data, not hidden behaviour.

```
policies/*.toml  ──►  Policy (validated schema)
                        │
                        ▼
                     Engine ──► backend: bwrap    (rootless userns, default)
                             └── backend: firejail (SUID, wide compat)
```

## GrapheneOS → PoC mapping

| GrapheneOS concept | PoC implementation |
|---|---|
| Per-app network toggle | `network = "none"` → netns isolation |
| Scoped storage | `fs_read` / `fs_write` allowlists, private tmp |
| seccomp-bpf syscall filter | `seccomp = "strict"` (+ firejail escape-syscall drop list) |
| hardened_malloc per app | `malloc = "hardened"` → LD_PRELOAD injection |
| Kill switch / resource cap | `timeout` → SIGKILL after N seconds |
| Per-app MAC profile | `apparmor = true` → generated profile via firejail `--apparmor=` |
| Memory / process caps | `memory_mb`, `cpu_seconds`, `max_file_mb`, `nproc` (kernel rlimits) |
| "What does this app do?" transparency | `python -m PoC explain <policy>` |

## Defense layers (all verified live on the Ubuntu test VM)

1. **netns** — no route out (`Errno 101` on every callback/exfil)
2. **AppArmor per-policy profile** — generated from TOML, kernel-enforced
   (blocks `~/.ssh`, systemd units, cron, `/proc/sys` writes, TCP stream)
3. **seccomp drop-list** — ptrace/bpf/mount/unshare/setns/kexec → EPERM
4. **capabilities** — `caps.drop=all`, no-new-privileges
5. **filesystem** — private `$HOME`, read-only system trees, write allowlist
6. **rlimits** — CPU/file-size/nproc (adaptive floor: never below running threads)
7. **hardened_malloc** — built from source on the VM, proven loaded
   (`grep -c hardened /proc/self/maps` → 5 regions inside the sandbox)
8. **timeout kill** — SIGKILL after policy timeout

## Anti-false-positive guarantees

The redteam harness (`redteam/runner.py`) distinguishes:

- *sandbox launch failure* → engine raises `SandboxLaunchError`,
  CLI exits 2, judge reports `ENGINE ERROR` (never a "win")
- *target never started* → exec shim writes `EXEC-STARTED-MARKER`
  to stderr; judges demand it before scoring containment
- *program output vs. Rich markup* → captured output is printed with
  `markup=False` so sample text cannot vanish into style tags

## Known limitations (honest gaps)

- RLIMIT_AS is skipped when hardened_malloc is active: the allocator
  reserves tens of GB of virtual address space up front; real RSS
  limiting needs cgroup v2 `memory.max` (roadmap).
- seccomp is deny-list based; a true allowlist mode is future work.
- Shared-kernel attacks remain out of scope by design → this gap is
  what justifies the VM-tier backend (QEMU micro-VMs, Windows track).

## Redteam validation

```bash
PYTHONPATH=src python3 -m PoC.redteam.runner --deploy   # engine+samples+profile → VM
PYTHONPATH=src python3 -m PoC.redteam.runner --round    # detonate 14 attacks
PYTHONPATH=src python3 -m PoC.redteam.scorecard         # attack_matrix.md
```

Latest result: **14/14 contained** with per-layer evidence
(`redteam/attack_matrix.md`, generated on the Ubuntu VM under the full stack).

## Usage

```bash
# from project root (uv):
uv run python -m PoC selftest
uv run python -m PoC run /bin/ls --policy src/PoC/policies/detonate-offline.toml -la
uv run python -m PoC explain src/PoC/policies/browser.toml
```

## Files mirrored from corebytes structure

```
PoC/
├── cli/main.py            ← mirrors corebytes/cli/main.py (Rich conventions)
├── config/configs.py      ← mirrors corebytes/config/configs.py
├── sandbox/
│   ├── policy.py          ← manifest schema + validation        [NEW concept]
│   ├── engine.py          ← policy → argv translation + exec   [NEW concept]
│   └── linux/
│       ├── bwrap_backend.py                               [NEW concept]
│       └── firejail_backend.py                            [NEW concept]
├── policies/*.toml        ← example manifests
├── selftest.py            ← proves enforcement works
└── tests/test_sandbox_poc.py
```

## Known limitations (honesty section)

- `jit` / W^X control is **not yet enforced** on Linux userspace; on Windows,
  ACG (Arbitrary Code Guard) is the direct equivalent and is planned for the
  real implementation.
- bwrap backend binds `/run/user/<uid>` read-only — Wayland GUI apps need a
  portal/socket proxy before they work under it. CLI detonation is unaffected.
- firejail `--private=<dir>` homes the process; whitelist paths outside `$HOME`
  are mounted read-only/write as declared.

## Integration path into corebytes (proposal)

1. `SandboxHandler.run_sandbox()` gains an optional `policy: Policy` parameter.
2. `LinuxSandbox.generate_profile()` becomes a firejail-backend adapter of the
   engine output.
3. GUI permission toggles later simply edit the manifest — no code changes.
