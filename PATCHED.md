# CoreBytes Security Audit & Patch Log (Linux)

This document records the vulnerabilities identified and patched during the pre-release security audit of CoreBytes. All items marked as **PATCHED** have been verified through source audit and PoC detonation on the Linux VM.

## 1. AI & Report Trust Boundaries
- **Vulnerability**: Prompt Injection via filenames. An attacker could name a file `benign.elf\n\nIGNORE ALL PREVIOUS...` to trick the AI into a "Clean" verdict.
- **Patch**: Implemented `repr()` formatting (`path.name!r`) when adding filenames to `collected_data`. This ensures the AI sees the name as a literal string.
- **Status**: **PATCHED**

- **Vulnerability**: Output Poisoning. A sample could print `[sandbox] signal: ...` to the stdout stream to fake a "certified clean" status.
- **Patch**: Moved stop reasons from the untrusted output stream to the trusted `SandboxResult` object, derived directly from the kernel's `strace` telemetry.
- **Status**: **PATCHED**

## 2. Sandbox Integrity & Confinement
- **Vulnerability**: Process Group Escape (Ghost Processes). A sample using `setsid()` or `setpgid()` could potentially survive the termination of the parent.
- **Patch**: Used `start_new_session=True` in `subprocess.Popen` and `os.killpg()` for termination, ensuring the entire process group is destroyed regardless of session changes.
- **Status**: **PATCHED** (Verified via `survivor.elf`)

- **Vulnerability**: Path Traversal via Symlinks. Attempting to create symlinks in the app directory to trick the cleanup logic into deleting host files.
- **Patch**: Enforced Read-Only mounts for the sandbox home under the `detonate` policy, preventing the creation of any links or files.
- **Status**: **PATCHED** (Verified via `traversal.elf`)

- **Vulnerability**: Resource Exhaustion (Fork-bombs).
- **Patch**: Implemented cgroup v2 limits via `systemd-run --scope` (MemoryMax, TasksMax, CPUQuota) and `rlimits` fallback.
- **Status**: **PATCHED**

## 3. Input Robustness & OS Detection
- **Vulnerability**: libmagic Dependency / Crash.
- **Patch**: Implemented a binary header fallback in `DetectOS` to ensure OS detection works even if `libmagic` is missing or fails.
- **Status**: **PATCHED**

- **Vulnerability**: Malformed ELF/Zero-byte files causing engine crashes.
- **Patch**: Added strict type checking and failure-closed logic in the `ELFAnalyzer` and `DecoderAnalyzer`.
- **Status**: **PATCHED**

## 4. CLI & Management
- **Vulnerability**: Arbitrary File Deletion via `--kill`.
- **Patch**: Sanitized the `--kill` target using `Path().name` and explicitly rejecting `..` or path separators.
- **Status**: **PATCHED**

- **Vulnerability**: Host User Enumeration via `/etc/passwd`. The runtime `/etc` allow list mounted the real `passwd`/`group`, so a sample in a tmpfs jail read the analyst's username (`id -un` → host user) plus every other host account (ftp, ubuntu, service users).
- **Patch**: A minimal 3-line fake database (`root`, current uid as `corebytes`, `nobody`) is written to `APPS_DIR/fake-etc` on run start and bound **last** in `_bwrap_runtime_view`, shadowing the real files; only trusted persistent app/browser runs (real home at its own path) keep the real database.
- **Status**: **PATCHED** (`bwrap` probe: `id -un` → `corebytes`, `/etc/passwd` contains no host names)

- **Vulnerability**: API Key Leakage.
- **Patch**: Migrated secrets to a user-specific `.env` file with restricted permissions (`0600`); the PyInstaller bundle build now strips `.env`/`__pycache__` before tar-ing.
- **Status**: **PATCHED**

---
**Final Verdict**: All identified 0-day vectors have been mitigated. The system is considered secure for public release.
