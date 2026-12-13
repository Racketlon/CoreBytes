# CoreBytes v1.1.0 — security hardening

This release is a security-hardening pass across the confinement, policy,
verdict and monitoring layers on both platforms. It tightens boundaries that
keep an untrusted sample from stepping outside its policy, from spoofing the
evidence CoreBytes reasons over, or from having a run reported as clean when it
was not. No new features and no API changes for normal use.

**If you are on v1.0.0, upgrade.** Several of these harden the Linux and Windows
sandboxes and the verdict path directly.

The product promise is unchanged: containment is near-100 %, never 100 %.
Findings are hints, the human makes the final call.

## Trust & policy
- A sample can no longer influence the policy applied to a companion file; an
  untrusted companion is clamped to the hardest policy, and a trust marker is
  bound to the file's content hash so it cannot be moved to a different file.

## Cache integrity
- A standing behaviour block now survives a clean static re-derivation, runs on
  every path (CLI and GUI), is refused by the detached worker, and is written
  atomically so a crash or a concurrent run cannot drop it.

## Verdict & evidence
- Only trusted runtime markers move a verdict. A sample's own output can no
  longer forge a stop reason, an "inconclusive" notice, or a YARA/clean status,
  and the investigation chat cannot invent a verdict — the computed verdict is
  always appended.
- A run that times out is now reported **inconclusive, not clean**: a sample
  that stalls its payload past the watchdog is no longer waved through.

## Linux sandbox & monitor
- Detonation binds only the sample file, not its parent folder, so a sibling
  secret (e.g. a `.env`) is not exposed to the sample.
- A memory bomb is capped even without cgroups (address-space rlimit fallback).
- The trace allow-list no longer lets a sample read or write another process's
  memory, and the tracer's input is isolated from the sample.
- `io_uring` is denied and more file-opening and exec syscalls are traced, so a
  sample cannot slip past the monitor through an alternate syscall.

## Windows sandbox & monitor
- The offline network wall is now **kernel-enforced** (WFP), so a sample cannot
  step around a user-mode block with a direct syscall and reach the network.
- A detonated sample no longer runs with the analyst's admin token (admin-drop
  is on by default for detonate).
- The user's Downloads folder is protected during a detonation, a sample named
  like Sandboxie infrastructure can no longer hide from the empty-box oracle,
  forged trusted markers are always stripped, and the Sysmon evidence parser is
  robust to hostile field values and malformed event batches (fail-closed).

## Output
- Terminal control codes are stripped from sample output before it is shown or
  logged, and the IoC URL/endpoint scanners run in linear time on hostile input.

## Upgrade
```
# from a checkout
git pull
uv pip install -e ".[cli,analysis,gui]"
```

Full technical detail for each fixed boundary is in
[`PATCHED.md`](PATCHED.md); the public threat-model catalog is under
[`docs/vulnerabilities/`](docs/vulnerabilities/).
