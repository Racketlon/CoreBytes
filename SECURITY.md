# Security Policy

CoreBytes executes untrusted binaries. Security reports are taken seriously
and handled privately until a fix is available.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ |
| < 1.0 | ❌ |

## Reporting a vulnerability

**Do not open a public GitHub issue for a security problem.**

Use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**). If that is not available, contact the
maintainer privately through the account listed on the project page.

Please include:

- the affected version and platform (Linux or Windows),
- a minimal description of the boundary that can be crossed,
- steps to reproduce, ideally as a test or a small proof of concept,
- the impact you see (confinement escape, host data exposure, verdict bypass,
  arbitrary process termination, …).

You should receive an acknowledgement within a few days. Fixes are developed
in private, recorded in [PATCHED.md](PATCHED.md) and released with a clear
description once verified.

## Out of scope

- Malware samples "not being detected" because a scanner lacks signatures —
  that is a detection gap, not a vulnerability in CoreBytes.
- Running a sample outside the provided sandbox, or disabling the human
  confirmation yourself.
- Social engineering and vulnerabilities in third-party tools CoreBytes
  installs (Sandboxie-Plus, Sysmon, Ollama) — report those to their vendors.

## Safe-use reminders

- Run samples only inside the CoreBytes sandbox and only on a machine you can
  reimage.
- Keep user namespaces enabled; the Linux backend relies on them.
- API keys live in `~/.corebytes/.env` with restrictive permissions and are
  never logged.
- If you believe a sample escaped confinement, stop the run, disconnect the
  machine and report it privately.
