# Security Audit Documentation

CoreBytes takes a proactive approach to security. Before any release, the codebase undergoes a rigorous security audit to identify and patch potential 0-day vulnerabilities.

## The Audit Process

The audit follows a "Red Team" methodology:
1. **Source Analysis**: Deep-dive review of all input-handling and sandbox-orchestration code.
2. **Attack Surface Mapping**: Identifying all points where untrusted data (filenames, sample output, API responses) reaches sensitive sinks (AI prompts, filesystem writes, shell commands).
3. **PoC Development**: Creating targeted exploits to attempt sandbox escapes, prompt injections, or denial-of-service attacks.
4. **Verification**: Detonating these exploits on a dedicated Linux VM to confirm if the vulnerability is exploitable.
5. **Remediation**: Patching the flaw and re-testing the PoC until it fails.

## The Patch Log

For a detailed list of every vulnerability discovered and the specific technical fix applied, see [PATCHED.md](../../PATCHED.md).

## Core Security Guarantees

CoreBytes maintains several fundamental security invariants:
- **No-Trust Output**: No text printed by a sample is ever used to make a security decision; only kernel-level telemetry (syscalls) is trusted.
- **Default-Deny Sandbox**: The `detonate` policy starts with zero network and zero write access.
- **Process Group Isolation**: Every run is isolated in its own session and process group to prevent "ghost" processes.
- **No Host Identity Leaks**: A detonated sample resolves itself as `corebytes` (fake `/etc/passwd` + `/etc/group`); the analyst's real username and all other host accounts never cross the fence.
- **Input Sanitization**: All user and sample-provided strings are sanitized or escaped before being used in filesystem paths or AI prompts.
