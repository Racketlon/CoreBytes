# Security Audit Documentation

CoreBytes takes a proactive approach to security. Before any release, the codebase undergoes a rigorous security audit to identify and patch potential 0-day vulnerabilities.

## The Audit Process

The audit follows a "Red Team" methodology:
1. **Source Analysis**: Deep-dive review of all input-handling and sandbox-orchestration code.
2. **Attack Surface Mapping**: Identifying all points where untrusted data (filenames, sample output, API responses) reaches sensitive sinks (AI prompts, filesystem writes, shell commands).
3. **Exploit checks**: Targeted runs that attempt sandbox escapes, prompt injections, or denial-of-service attacks.
4. **Verification**: Confirming on the analysis machines whether the issue is reachable.
5. **Remediation**: Patching the flaw and checking that the same path no longer works.

## The Patch Log

For a categorized list of every vulnerability, its patch and its status, see [PATCHED.md](../../PATCHED.md).

## Core Security Guarantees

CoreBytes maintains several fundamental security invariants:
- **No-Trust Output**: No text printed by a sample is ever used to make a security decision; only kernel-level telemetry (syscalls) is trusted.
- **Default-Deny Sandbox**: The `detonate` policy starts with zero network and zero write access.
- **Process Group Isolation**: Every run is isolated in its own session and process group to prevent "ghost" processes.
- **No Host Identity Leaks**: A detonated sample resolves itself as `corebytes` (fake `/etc/passwd` + `/etc/group`); the analyst's real username and all other host accounts never cross the fence.
- **Input Sanitization**: Untrusted strings are escaped before entering AI prompts, and policy names are rejected when they contain path separators or relative-path components; every filesystem path derived from a name is additionally checked to stay under its registry root (see `PATCHED.md`).
