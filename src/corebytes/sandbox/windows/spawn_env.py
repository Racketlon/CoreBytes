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
any user-defined vars) for the process it launches *directly*, and that
injection is outside a ``Popen``'s control. On an analyst's host those values
routinely name the analyst (``C:\\Users\\<name>\\...`` tool dirs, ``OneDrive``,
``PSModulePath``), so a sample launched directly would still read the operator's
identity from its own environment.

**That residual is now closed by the box launcher.** The registry rebuild hits
only the *directly launched* process, so CoreBytes launches the tiny
``corebytes_box_launcher`` binary (:func:`box_launcher_source`) as the box
target -- Sandboxie rebuilds *its* environment, which it discards -- and the
launcher re-execs the real sample with only the variables of
:func:`sandbox_spawn_env`, passed on its command line by :func:`launcher_env_args`
(Sandboxie does not rewrite a command line). A child spawned with an explicit
environment block gets no registry injection, so the sample sees exactly this
allowlist and nothing that names the analyst. Verified on the lab guest: the
sample's environment is the nine fixed variables below, zero username, zero
secret -- the Windows twin of bwrap's ``--clearenv`` + curated ``--setenv``.
"""

from __future__ import annotations

import os
from pathlib import Path

from corebytes.config.constants import (
    _BOX_LAUNCHER_DIR,
    WINDOWS_BOX_LAUNCHER_NAME,
)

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


def launcher_env_args() -> list[str]:
    """Return the box launcher's ``--set NAME=VALUE`` arguments.

    Summary:
        Render :func:`sandbox_spawn_env` as the command-line arguments the box
        launcher applies to the sample's environment. The launcher clears its own
        (Sandboxie-rebuilt, identity-bearing) environment and sets exactly these,
        so the sample sees this allowlist and nothing else. The values travel on
        the command line because the launcher cannot read them from its own
        environment (Sandboxie replaced it) and because Sandboxie does not rewrite
        a command line. The policy lives only here; the launcher hard-codes
        nothing (CLAUDE.md Rust rule: no duplicated Python constants).

    Returns:
        list[str]: A flat ``["--set", "NAME=VALUE", "--set", ...]`` list, one
        pair per variable of :func:`sandbox_spawn_env`, ready to splice into the
        launch argv before the ``--`` separator.
    """
    args: list[str] = []
    for name, value in sandbox_spawn_env().items():
        # NAME is always a fixed identifier (no '='); VALUE is a path/flag. The
        # launcher splits on the first '=', so a '=' inside VALUE is preserved.
        args.extend(("--set", f"{name}={value}"))
    return args


def box_launcher_source() -> Path:
    """Return the path to the packaged box-launcher binary.

    Summary:
        Locate the ``cb_box_launcher.exe`` that ships inside the package (built
        from ``rust/corebytes_box_launcher`` by the Windows build and placed in
        ``sandbox/windows/bin/``; never committed). The caller copies it beside
        the sample for each run, because the hardened detonate box can execute a
        launch target only from a ReadFilePath'd, non-closed folder.

    Returns:
        Path: The absolute path to the packaged launcher. The path is returned
        whether or not the file exists; the caller fails closed if the copy of a
        missing launcher raises (invariant 8), rather than running the sample
        with an un-scrubbed environment.
    """
    return (
        Path(__file__).resolve().parent / _BOX_LAUNCHER_DIR / WINDOWS_BOX_LAUNCHER_NAME
    )
