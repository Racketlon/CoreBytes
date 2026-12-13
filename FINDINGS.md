# Findings

A community triage list for CoreBytes. Anyone can add a finding: something that
looks wrong, weak, or missing. You don't need a fix or a proof — a clear
description of *what* and *where* is enough for a maintainer, the community or
an AI agent to pick up, confirm and patch.

## Read this first — what goes where

CoreBytes runs untrusted code, so not every finding belongs in a public file.

- **A confinement escape, policy bypass, verdict bypass, monitor evasion — any
  way a sample could cross a boundary →** do **not** put it here. Report it
  privately as described in [SECURITY.md](SECURITY.md) (GitHub → **Security →
  Report a vulnerability**). Publicly describing an unpatched escape puts
  everyone currently running CoreBytes at risk. Once it is fixed it gets a
  public entry in [PATCHED.md](PATCHED.md).
- **Everything else →** here. Non-exploitable bugs, robustness and hardening
  ideas, false-positive / noise reports, confusing output, performance, docs
  that disagree with the code, feature gaps.

If you are not sure which bucket a finding is in, treat it as sensitive and use
the private channel. A maintainer can always move it here later.

## The one hard rule

**No exploitation code.** Describe what is vulnerable and how you think it fails.
Never paste a working payload, proof-of-concept, or copy-paste steps that run an
escape as-is. *"The X parser trusts attacker-controlled section names"* — good.
A ready-to-run escape — not allowed, and it will be removed.

## How to add a finding

Copy the template, fill in what you know, and append it under **Open**. Leave the
ID blank — a maintainer assigns it.

```
### F-000 — <one-line title>
- Area: <sandbox-linux | sandbox-windows | policy | verdict | monitor | ai | static | cli | gui | docs | other>
- Severity (your guess): <low | medium | high | not sure>
- What is wrong / weak: <plain description, no exploit code>
- How / why you think it fails: <mechanism, still no exploit code>
- Where (if known): <file / function / line>
- Suggested direction (optional): <idea for a fix>
- Reporter: <name or handle>
- Status: open
```

Status moves: `open` → `confirmed` → `patched` (then it is described in
[PATCHED.md](PATCHED.md) and removed from here) / `false-positive` / `by-design`
(a deliberate trade-off, kept here with a one-line reason so it is not
re-reported).

A finding that turns out to be a boundary escape is pulled from this file
immediately and handled privately.

## Open

_Be the first — add a finding above this line using the template._

## Closed (non-sensitive)

False-positives and by-design calls are kept here briefly so they are not
re-reported. Patched issues live in [PATCHED.md](PATCHED.md), not here.

### F-003 — a `tkill`/`tgkill` sample reads as inconclusive, not clean
- Area: verdict
- Verdict: **false-positive** (the mechanism already behaves correctly).
- What was checked: a sample that kills itself with `tkill`/`tgkill` ends the
  run before the monitor can observe it. The concern was that this might pass as
  clean.
- Result: the run is reported **inconclusive**, not clean — exactly the
  fail-closed behaviour we want. No code change. The behaviour is pinned by the
  inconclusive-marker tests in `tests/cli/test_verdict.py`.
- Reporter: Pass-1 review
- Status: false-positive

> The Pass-1/Pass-2 hardening pass patched a set of boundary findings
> (trust/policy, cache integrity, verdict/evidence, Linux and Windows
> sandbox/monitor, output). Those are confinement/verdict/monitor issues, so by
> the rule above they are **not** listed here — each has a public write-up in
> [PATCHED.md](PATCHED.md).
