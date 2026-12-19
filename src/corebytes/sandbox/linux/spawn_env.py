"""The scrubbed process environment a bubblewrap box is spawned with.

bubblewrap's ``--clearenv`` wipes the environment the *sandboxed* program
sees, but it does **not** touch bubblewrap's own process environment. Inside
the box ``bwrap`` is PID 1 (the gate shell execs it in the same pid), and
``/proc/1/environ`` is owned by the box uid - so a detonated sample, or an
attacker who reached code execution through a boxed app, can read it. If
CoreBytes spawned ``bwrap`` with its own environment, that one file would hand
the box every secret the CoreBytes process holds: the VirusTotal and Hybrid
Analysis API keys that :mod:`corebytes.config.env` loads from the user's
``.env`` into ``os.environ`` are the worst of them (invariant 10 - a sample or
an intruder must never reach the operator's secrets).

So a box is spawned with the environment this module builds, and nothing else.
It is an **allowlist**, default-deny: a fixed ``PATH`` so ``bwrap`` (and the
gate shell that execs it by name) is found, plus only the few non-secret
operational variables the launch pipeline genuinely needs -
``XDG_RUNTIME_DIR`` and ``DBUS_SESSION_BUS_ADDRESS`` so ``systemd-run --user``
can reach the user's systemd manager to apply the cgroup caps (limits.py).
Those name the user's runtime dir (``/run/user/<uid>``); they reveal only the
uid, which the sample already runs as and can read with ``getuid()``, and they
carry no secret and not the analyst's username. Everything else - API keys,
HOME, USER, the host ``PATH`` value (which can name the analyst's home) - is
dropped. The box's *own* environment is still built separately and applied
with ``--setenv`` after ``--clearenv`` by the backends; this module only
governs what the ``bwrap`` process itself runs with.
"""

from __future__ import annotations

import os

# A fixed, identity-free system PATH. ``bwrap`` ships in /usr/bin on every
# supported distro, so this always finds it; using a constant (rather than the
# host's PATH) keeps the analyst's home and username out of /proc/1/environ.
# It mirrors the hard-coded in-box PATH the backends set via --setenv.
BWRAP_SPAWN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# The working directory to spawn ``bwrap`` in. The launcher's own cwd is the
# analyst's project directory (e.g. /home/<user>/CoreBytes); a shell exports it
# as ``PWD`` and the kernel exposes it as ``/proc/1/cwd``, both readable inside
# the box - another way the host username leaks past the fake-identity view. A
# neutral "/" removes it. Every path the box needs is absolute, and the sample
# binary is resolved to an absolute path before launch, so the cwd is never
# used to find anything.
BWRAP_SPAWN_CWD = "/"

# Non-secret variables copied through from the host *only* if present, because
# the launch machinery needs them: systemd-run --user reads these to reach the
# user's systemd manager and apply the cgroup caps. They name /run/user/<uid>,
# so they disclose the uid (already known to the sample) and nothing more - no
# secret, no username. Keep this list minimal; never add a value from .env.
_OPERATIONAL_PASSTHROUGH = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")


def bwrap_spawn_env() -> dict[str, str]:
    """Return the minimal, secret-free environment to spawn a bwrap box with.

    Summary:
        The environment handed to the ``Popen`` that starts a bubblewrap box,
        so no host secret (an API key, the analyst's identity) can ever surface
        in the box's ``/proc/1/environ``. Built by allowlist: a fixed PATH plus
        the few non-secret variables the launch pipeline needs, nothing else.

    Returns:
        dict[str, str]: ``PATH`` set to :data:`BWRAP_SPAWN_PATH`, plus any of
        :data:`_OPERATIONAL_PASSTHROUGH` that are set in the host environment.
        A fresh dict every call - callers never share or mutate a global.
    """
    env = {"PATH": BWRAP_SPAWN_PATH}
    for key in _OPERATIONAL_PASSTHROUGH:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    return env
