# Security: the human gate (`security/human_gate.py`)

The gate between a CLI flag and a skipped protection stage. It exists for
one scenario: a script (yours, or someone else's) runs `corebytes file
--no-vt --no-ha -y`, and the weakest decision in the chain would be "flags
said so".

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
