# Custom monitors (plugins)

A monitor reads the sandbox's **evidence tail** (the trusted runtime output our
tracer/OS writes) during a detonation and flags something in it. You can drop in
your own without touching the codebase.

- **Where:** `~/.corebytes/monitors/<Name>/` (env override
  `CORE_BYTES_MONITORS_DIR`). `<Name>`: 1–64 ASCII letters/digits/`-`/`_`.
- **Loader:** `monitoring/plugins.py`. **Contract:** `monitoring/base.py`.
- **Additive:** plugins run *alongside* the built-in Signal and Honeypot
  monitors; they never replace them.
- **Manage:** `corebytes settings monitors` (and `monitor-enable` /
  `monitor-disable`).
- Deep dive: [monitoring/plugins.md](../monitoring/plugins.md).

> A plugin only ever receives **text**. It cannot pick a policy, change seccomp,
> grant a capability, see a process handle, or set a trust marker — so a plugin
> can never weaken confinement (CLAUDE.md §2). A broken plugin is skipped, never
> fatal to the analysis, and shown as `[INVALID]` by `settings monitors`.

---

## The contract

Subclass `corebytes.monitoring.base.Monitor` (an ABC) with a **zero-argument
constructor** and implement one method:

```python
def scan(self, tail: str) -> MonitorFinding | None
```

Return a `MonitorFinding(reason, matched)` to flag a hit, or `None` for nothing.
`reason` is the plain-language line the user sees; `matched` is the exact text
that triggered it.

## Folder layout: `main.py` is the entry

Each monitor is a **folder** whose root holds a `main.py`. That one file is what
CoreBytes imports; the monitor may be as large as you like and split across as
many further files and subpackages in the folder as you want. `main.py` is
imported **as a package rooted at the folder**, so it reaches its own files with
relative imports (`from . import rules`, `from .parse import alerts`).

```
~/.corebytes/monitors/
├── CryptoMinerStrings/          # small: just main.py
│   └── main.py
└── Snort/                       # big: main.py + its own modules/subpackages
    ├── main.py                  # the entry — defines the Monitor subclass
    ├── rules.py                 # a sibling module
    └── parse/                   # a subpackage
        ├── __init__.py
        └── alerts.py
```

> The folder name (`Snort`, `CryptoMinerStrings`) is the monitor's id — what
> `corebytes settings monitors` lists and what you enable/disable by. 1–64 ASCII
> letters/digits/`-`/`_`. If there is no `main.py`, a legacy `__init__.py`,
> `monitor.py`, or a lone `.py` file is still accepted.

## Example: a small single-file monitor (`main.py`)

```python
# ~/.corebytes/monitors/CryptoMinerStrings/main.py
"""Flag a couple of mining-pool tells in the sandbox evidence tail."""

from corebytes.monitoring.base import Monitor, MonitorFinding

_NEEDLES = ("stratum+tcp://", "xmrig", "minergate")


class CryptoMinerStrings(Monitor):
    """Hint when the run's output mentions a mining pool or miner."""

    def scan(self, tail: str) -> MonitorFinding | None:
        low = tail.lower()
        for needle in _NEEDLES:
            if needle in low:
                return MonitorFinding(
                    reason="possible crypto-miner activity",
                    matched=needle,
                )
        return None
```

## Example: a full multi-file monitor (`Snort/`)

The same monitor, split across files — `main.py` imports a sibling module and a
subpackage, exactly as a larger detector would.

```python
# ~/.corebytes/monitors/Snort/main.py — the entry point
from corebytes.monitoring.base import Monitor, MonitorFinding

from . import rules                     # sibling module
from .parse.alerts import first_alert   # subpackage


class Snort(Monitor):
    """Scan the evidence tail against this monitor's own rule table."""

    def scan(self, tail: str) -> MonitorFinding | None:
        hit = first_alert(tail, rules.SIGNATURES)
        if hit is None:
            return None
        signature, line = hit
        return MonitorFinding(reason=f"Snort rule matched: {signature}", matched=line)
```

```python
# ~/.corebytes/monitors/Snort/rules.py
SIGNATURES = {
    "ET MALWARE beacon": "malware-beacon",
    "ET SCAN port sweep": "port-sweep",
}
```

```python
# ~/.corebytes/monitors/Snort/parse/__init__.py   (empty — marks a package)
```

```python
# ~/.corebytes/monitors/Snort/parse/alerts.py
def first_alert(tail, signatures):
    """Return (signature_id, matching_line) for the first rule that hits."""
    for line in tail.splitlines():
        for needle, signature in signatures.items():
            if needle in line:
                return signature, line
    return None
```

Enable/check either one:

```bash
corebytes settings monitors                     # lists them (default enabled)
corebytes settings monitor-disable Snort        # turn one off by its folder name
```

Both findings above are **annotate-only**: a hint shown to the user that never
stops the run or moves the verdict (CLAUDE.md §2.5 — raw text suspicion is never
proof on its own). To let one stop the run, read the next section.

---

## Opt-in stop authority

If — and only if — your monitor's signal is high-precision trusted *runtime*
evidence, you can let a hit **stop the detonation**.

### How `stop()` actually works (read this before you write it)

`stop()` is a **declaration marker, not a handler**. Three things follow, and
they are easy to get wrong:

1. **Where you set it:** as a method on your `Monitor` subclass — nowhere else.
2. **What flips the switch is its *presence*, not its *body*.** The loader does
   `callable(getattr(cls, "stop", None))` (`plugins._has_stop_authority`). A
   class that *has* a callable `stop` → `LoadedMonitor.stops = True`; a class
   without one → annotate-only. The signature and return value don't matter.
3. **The body is never executed.** CoreBytes never calls `monitor.stop()`
   anywhere — "detecting lives here, killing lives in the sandbox"
   (`monitoring/base.py`). Do **not** put kill/cleanup logic in it expecting it
   to run; it won't. A `pass` body is correct and honest.

What the marker *does*: `monitoring/registry.handler_for_platform()` puts a
`stops=True` plugin into the handler's **stopping** group (next to the built-in
Signal/Honeypot monitors) instead of the **annotating** group. During a run the
stopping group is scanned first-finding-wins (`MonitorHandler.scan`); that first
finding ends the run, and the sandbox platform code performs the actual kill
(e.g. a cgroup-kill on Linux). So the monitor *decides*; the sandbox *acts*.

```python
class RansomNoteDropped(Monitor):
    """A ransom note written during the run is strong, trusted evidence."""

    def scan(self, tail: str) -> MonitorFinding | None:
        if "YOUR FILES HAVE BEEN ENCRYPTED" in tail:
            return MonitorFinding(
                reason="ransom note written during execution",
                matched="YOUR FILES HAVE BEEN ENCRYPTED",
            )
        return None

    # The *presence* of a callable `stop` is the opt-in. Its body never runs —
    # the sandbox does the killing — so a no-op body is correct.
    def stop(self) -> None:  # pragma: no cover - marker only
        ...
```

Confirm which group a monitor lands in with the CLI — it prints the resolved
authority straight from this mechanism:

```
$ corebytes settings monitors
plugin monitors (~/.corebytes/monitors):
  [enabled ] CryptoMinerStrings  (annotate-only)      # no stop() method
  [enabled ] RansomNoteDropped   (can stop)           # has stop() method
```

> Give a plugin stop authority only when the signal genuinely does not occur in
> benign runs. A single stopped sample proves the mechanism worked on *that*
> sample — never a detection rate. The built-ins `honeypot.py` / `signals.py`
> (same package) are good reference implementations of `scan()`.
