"""The scrubbed process environment a Sandboxie box is spawned with.

Sandboxie isolates the filesystem, the registry and kernel objects, but it does
**not** sanitize the *process-level* environment: a boxed process inherits the
environment of whatever launched it (``Start.exe``), which inherits CoreBytes'.
If CoreBytes launched the box with its own environment, a detonated sample could
read every secret the process holds with a plain ``GetEnvironmentVariable`` --
the VirusTotal and Hybrid Analysis API keys that :mod:`corebytes.config.env`
loads from the user's ``.env`` into ``os.environ`` are the worst of them
(invariant 10: a sample must never reach the operator's secrets). This is the
Windows twin of the Linux ``/proc/1/environ`` leak, and the fix mirrors Linux's
``--clearenv`` + curated ``--setenv``: the box is spawned from a minimal,
built-from-scratch environment rather than CoreBytes' own.

The environment is an **allowlist**, default-deny. It carries only the Windows
variables a process needs to start and run -- ``SystemRoot`` and friends, a
*fixed* system ``PATH`` (never the host's, which can name the analyst's home) --
and omits every secret and every host-identity variable (``USERNAME``,
``USERPROFILE``, ``COMPUTERNAME``, ``APPDATA``/``LOCALAPPDATA``, the user-path
``TEMP``/``TMP``). Every secret is gone simply because it was never on the list.

**Scope (verified on the lab guest).** This governs only what the launcher hands
the box, so it reliably strips the *process-only* values -- which is exactly
where the secrets live (``.env`` -> ``os.environ``), and where the per-session
identity vars (``USERNAME``/``USERPROFILE``/``COMPUTERNAME``/``APPDATA``) live.
Sandboxie *additionally* rebuilds a boxed process's environment from the
registry (``HKLM`` and ``HKCU\\Environment``: ``PATH``, ``TEMP``, ``JAVA_HOME``,
any user-defined vars), and that injection is outside the launcher's control.
So a registry ``PATH`` whose entries name the analyst's home (``C:\\Users\\<name>
\\...`` tool dirs) still reaches the box -- a residual identity disclosure (never
a secret), the Windows cousin of the Linux ``/proc/1/cmdline`` bind-path
residual. Closing it needs box-level registry-environment control, tracked
separately; this module shuts the secret leak, which was the critical one.
"""

from __future__ import annotations

import os

# Windows variables copied through from the host *only if present*: they are
# machine/OS facts, never identity or secrets. Hardware descriptors and the
# standard all-users program/data paths (which hold no username).
_SAFE_PASSTHROUGH = (
    "SystemDrive",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ALLUSERSPROFILE",
    "PUBLIC",
    "DriverData",
)

# A standard PATHEXT, independent of the host, so a boxed program resolves the
# usual executable extensions without us carrying whatever the host set.
_FIXED_PATHEXT = ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC"

# Fallback Windows root if, improbably, the host sets no SystemRoot.
_DEFAULT_SYSTEMROOT = r"C:\Windows"


def sandbox_spawn_env() -> dict[str, str]:
    """Return the minimal, identity-free environment to spawn a box with.

    Summary:
        The environment handed to the ``Popen`` that launches a sample in its
        Sandboxie box, so no host secret (an API key) and no host identity (the
        analyst's name, the machine name) can be read from inside the box.
        Built by allowlist from ``SystemRoot``, so it does not depend on the
        host's own ``PATH``/``TEMP`` values (which name the analyst's home).

    Returns:
        dict[str, str]: A fresh environment dict -- ``SystemRoot``/``windir``, a
        fixed system ``PATH``, ``COMSPEC``, ``PATHEXT``, a neutral ``TEMP``/
        ``TMP`` under the Windows root, and the machine/OS facts of
        :data:`_SAFE_PASSTHROUGH` that are set. No secrets, no username.
    """
    system_root = os.environ.get("SystemRoot") or _DEFAULT_SYSTEMROOT

    # A fixed system PATH built from the Windows root: the standard locations a
    # Windows process expects, and nothing from the host's own PATH (which can
    # carry per-user tool directories that name the analyst).
    path = ";".join(
        (
            rf"{system_root}\system32",
            system_root,
            rf"{system_root}\System32\Wbem",
            rf"{system_root}\System32\WindowsPowerShell\v1.0",
        )
    )

    env = {
        "SystemRoot": system_root,
        "windir": system_root,
        "PATH": path,
        "PATHEXT": _FIXED_PATHEXT,
        "COMSPEC": rf"{system_root}\system32\cmd.exe",
        "OS": "Windows_NT",
        # A neutral temp under the Windows root, not the host's per-user temp
        # (which is C:\Users\<name>\AppData\Local\Temp -- a username leak).
        # Sandboxie virtualizes the writes regardless.
        "TEMP": rf"{system_root}\Temp",
        "TMP": rf"{system_root}\Temp",
    }
    for key in _SAFE_PASSTHROUGH:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    return env
