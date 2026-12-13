# Vulnerability & threat-model catalog

This folder is the **public, defensive** view of CoreBytes' security: the
classes of attack it is built to withstand, the trust boundary each one tests,
how that boundary is enforced in code, and the residual risk that remains. It is
written for analysts, contributors and auditors who want to understand *why* the
invariants in `CLAUDE.md` §2 exist before changing the sandbox, policy or
verdict layers.

It is **not**:

- an exploit collection — there is never runnable attack code here (that stays
  in the gitignored `exploits/` lab, `CLAUDE.md` §8);
- a fix changelog — that is [`PATCHED.md`](../../PATCHED.md), in chronological
  order;
- a community triage list — that is [`FINDINGS.md`](../../FINDINGS.md).

Each catalog page describes a **class**, not a single bug, so it stays useful as
new variants appear.

## Page template

```
# <Boundary name> (e.g. "Trusted-marker spoofing")

## The boundary
Which §2 invariant this protects, in one or two sentences.

## Attacker model
What the attacker controls (a sample's output? a companion file? a path name?)
and what they are trying to make CoreBytes believe or do.

## Why it is tempting to get wrong
The naive implementation that looks correct but isn't — described as a class,
no runnable code.

## How CoreBytes enforces it
The mechanism that holds the line: the function/module, the trust source, the
fail-closed default. Link the code and the regression test.

## Residual risk
What is *not* covered, and the "near-100 %, never 100 %" caveat.

## References
PATCHED.md entries, tests, and related pages.
```

## Proposed catalog (one page per class)

| Page | Boundary / §2 invariant | Seeded from |
|---|---|---|
| `sample-output-is-not-evidence.md` | §2.3 — a sample's own output is never trusted (forged stop/inconclusive markers, terminal injection, trace-pipe injection) | #4, #7, #10, #21 |
| `trusted-markers.md` | §2.3/§2.4 — verdict-moving facts come only from trusted markers (YARA marker, kill marker) | #10, #17–#19 |
| `companion-policy-trust.md` | §2.1/§2.8 — a sample can't choose its own policy; trust is bound to content | #1, #2 |
| `the-ai-never-decides.md` | §2.4 — the model phrases, `verdict.py` decides | #20 |
| `monitor-evasion.md` | §2.3 — a sample can't hide behaviour from the monitor (syscall choice, path tricks, parse faults) | #4, #9, #13, #14, #15 |
| `resource-containment.md` | §2.8 — detonation can't exhaust the host (memory/pids/time) | #12, #16 |
| `filesystem-exposure.md` | §2.1 — detonation sees only what the policy grants | #23, #24 |
| `cache-integrity.md` | §2.8 — a standing block survives re-derivation, concurrency and corruption | #5, #6, #11, #28 |
| `input-robustness.md` | availability — untrusted input can't stall analysis (ReDoS) | #22 |

## Status

This README is the **proposal**. The seeded example below shows the intended
shape; the remaining pages are filled in from the matching `PATCHED.md` entries
as the catalog is built out. The maintainer decides scope before expansion.

---

# Example page — Sample output is not evidence (§2.3)

## The boundary
A detonated sample fully controls its own stdout and the file paths it touches.
None of that is trusted: only markers written by the OS or CoreBytes' own tracer,
and scanner/reputation facts, may move a verdict (`CLAUDE.md` §2.3).

## Attacker model
The sample tries to make its own bytes look like a trusted signal — a stop
reason, an "inconclusive" notice, a clean-looking terminal, or a forged syscall
line in the trace stream the monitor parses.

## Why it is tempting to get wrong
Reading the captured stream for a phrase ("monitoring lost") or a marker shape
(`[sandbox] signal: ...`) without first separating *who wrote it*. Printing the
captured stream straight to the analyst's terminal. Letting the sample share the
file descriptor the tracer writes to.

## How CoreBytes enforces it
- Sample-written marker lines are stripped before the real marker is appended,
  on every run and both platforms (`sandbox/result.py:strip_kill_markers`).
- The "inconclusive" state is read only from the trusted kill-marker line, never
  from an arbitrary output line (`cli/verdict.py:sandbox_inconclusive`).
- Terminal control codes are removed from sample output before it is shown or
  logged (`sandbox/result.py:strip_control_codes`).
- The sample's stdin is redirected to `/dev/null` so it never inherits the trace
  pipe (`sandbox/linux/backends.py`, trace wrapper).

## Residual risk
Containment is near-100 %, never 100 %: a kernel bug shared by host and guest is
out of scope here (see `PATCHED.md`). The monitor reports *hints*, and the human
makes the final call.

## References
PATCHED.md: #4, #7, #10, #21. Tests: `tests/sandbox/test_result.py`,
`tests/cli/test_verdict.py`.
