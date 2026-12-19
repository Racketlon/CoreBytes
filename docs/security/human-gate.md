# Security: the human gate (`security/human_gate.py`)

The gate between a CLI flag and a skipped protection stage. It exists for
one scenario: a script (yours, or someone else's) runs `corebytes file
--no-vt --no-ha -y`, and the weakest decision in the chain would be "flags
said so".

## The flow

`require_human(...)` is the whole gate: a TTY is mandatory (a scraped pipe
is refused outright), a mixed-class challenge is generated, and the typed
answer is checked in constant time for up to `HUMAN_GATE_ATTEMPTS` tries.
There is no stored pass and no "skip" argument — the only non-interactive
outcome is the refusal (`HumanGateError` → exit 2), never a silent run.

```mermaid
flowchart TD
  R["require_human()"] --> TTY{"_is_tty(stdin)?"}
  TTY -->|no| REF["HumanGateError<br/>'requires an interactive terminal'"]
  TTY -->|yes| GEN["generate(length):<br/>1 lower + 1 upper + 1 digit + 1 special,<br/>minus ambiguous glyphs, shuffled"]
  GEN --> SHOW["render the boxed challenge + prompt"]
  SHOW --> LOOP{"attempts left?"}
  LOOP -->|"readline EOF / empty"| ABORT["HumanGateError (aborted)"]
  LOOP -->|typed| EQ{"_constant_time_eq(answer, code)?<br/>hmac.compare_digest"}
  EQ -->|yes| OK["'verified.' → return code → stage proceeds"]
  EQ -->|no| DEC["decrement, 'incorrect.'"]
  DEC --> LOOP
  LOOP -->|exhausted| FAIL["HumanGateError<br/>'human verification failed'"]
```

> This is the *waiver* gate, raised only when `--no-vt` / `--no-ha` switch
> off a network stage (`cli/main.py` → `check_access`). It is distinct from
> the sandbox detonation's own **y/n** prompt in `sandbox_stage` — the
> run/stop decision that invariant 2 (no auto-yes) protects. Neither gate
> has a flag that answers it automatically in production code.

## The challenge

A short self-attestation puzzle:

- `HUMAN_GATE_LENGTH = 8` random words to type, `HUMAN_GATE_ATTEMPTS = 3`
  tries, on failure exit code 2 (`cli/access.py`),
- the puzzle is not a CAPTCHA (there is no remote verifier) but a
  *consciousness game*: whoever drives the session (`--no-vt`,
  `--no-ha`, `-y`) must type something before the layers get switched
  off, so fully automated disablement is not a one-keystroke operation.

## Where it is enforced

`cli/main.py` calls `check_access(...)` only when `--no-vt` or `--no-ha`
is present — a full default run passes through without any gate; the flags
are deliberately the "expert moves", so each one personally raises the
question they waive (read property: the gate protects the *skipped layers*,
not your keyboard).

## Why not store the gate

No database, no log: the gate is a *fact of the invocation* — a script that
waives the layers relies on the user at the keyboard verifying that waiving
is intended. If the verify is unwelcome in scripted environments, the
explicit exit code 2 is the bypass mechanism, not another flag.
