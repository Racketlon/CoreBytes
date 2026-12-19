# Monitoring: user-supplied Monitor plugins

`monitoring/plugins.py` — how a user adds their **own** runtime detector without
touching CoreBytes' source. Drop a Python module that defines a `Monitor`
subclass into `~/.corebytes/monitors/<Name>/` and CoreBytes auto-loads it at
analysis start and runs it **alongside** the built-in Signal and Honeypot
monitors. Loading is additive and fail-closed: a plugin can extend detection but
can never replace, weaken, or crash the built-ins. This is the contributor-
facing twin of [monitoring.md](monitoring.md), which covers the built-in
detectors and the handler; read that first for the `Monitor` contract and the
one-judged-stream rule.

- Plugins root: `~/.corebytes/monitors/<Name>/` (the `MONITORS_DIR` constant,
  overridable via `CORE_BYTES_MONITORS_DIR` for tests).
- Code: `monitoring/plugins.py` (loader), `monitoring/registry.py` (assembly +
  the `_SafeMonitor` guard), `monitoring/base.py` (the contract).

---

## The interface a plugin implements

A plugin is a `Monitor` (`monitoring/base.py`): a pure scanner with a
zero-argument constructor.

```python
# ~/.corebytes/monitors/SnortMonitor/monitor.py
from corebytes.monitoring.base import Monitor, MonitorFinding


class SnortMonitor(Monitor):
    platforms = ("linux",)   # optional; absent means every platform

    def scan(self, tail: str) -> MonitorFinding | None:
        if "ET MALWARE" in tail:
            return MonitorFinding(
                reason="Snort flagged malware traffic",  # plain user language
                matched="ET MALWARE",
            )
        return None

    def stop(self) -> bool:      # OPTIONAL — see "Stop authority" below
        return True
```

The contract is deliberately small — a tail of trusted text in, a finding or
`None` out. A `Monitor` holds **no process handle and no kill authority** (the
sandbox kills, never the monitor), which is exactly what lets a new detector —
a Snort reader, an ETW tail — join without touching the sandbox. From the
scanner contract a plugin *cannot* pick a policy, change the seccomp set, grant
a path/syscall/network capability, or set a trusted static marker (invariants
1, 5, 9) — those are simply not reachable.

A folder may be a package (`__init__.py`), a conventional `monitor.py`, or a
single `.py` file; a package is preferred so multi-file plugins resolve their own
imports. The loader imports it under a unique `corebytes_monitor_plugin_<name>`
module id **without touching `sys.path`**, so a plugin can never shadow a stdlib
or CoreBytes module. Only `Monitor` subclasses *defined in the plugin module*
are instantiated — importing a built-in for reference does not re-instantiate it.

---

## Discovery and registration — additive, built-ins first

`handler_for_platform()` (`registry.py`) assembles the per-run handler. The
built-in detectors are added first, as the stopping group, in declared order;
then `load_plugins()` reads the user's folders and each enabled plugin is added
to **either** the stopping group (it declared `stop()`) **or** the annotating
group (observe-only). Plugins are always *appended* — they never displace or
reorder a built-in.

```mermaid
flowchart TD
  subgraph Builtins["built-in detectors (our trusted code)"]
    B1["SignalMonitor"] --> B2["HoneypotMonitor"]
  end
  subgraph User["~/.corebytes/monitors/&lt;Name&gt;/ (user's own code)"]
    P1["plugin A"]
    P2["plugin B (bad / unimportable)"]
    P3["plugin C"]
  end
  Builtins --> H["handler_for_platform(platform, intent, instance)"]
  P1 -->|"load_plugins(): import, find Monitor subclass, construct"| H
  P2 -->|"fails closed → skipped (reason in load_errors)"| X["not loaded;<br/>built-ins + others still run"]
  P3 -->|"wrapped in _SafeMonitor guard"| H
  H --> G{"per plugin:<br/>enabled for this platform + instance?"}
  G -->|"declares stop()"| S["stopping group (appended after built-ins)"]
  G -->|"observe-only"| A["annotating group ([sandbox] note: hints)"]
  G -->|disabled| D["left out, reported as disabled"]
  S --> O["MonitorHandler: ordered scan, FIRST finding wins"]
  A --> O
  B1 --> O
```

Settings resolution is **per call, never cached**, so a user who edits settings
or drops in a new plugin between runs sees it on the next detonation.
`_plugin_applies()` honours an optional `platforms` attribute (a malformed one
fails *open* to all platforms — a plugin's own bug must not silently disable the
user's observer).

---

## Trust model — the user installs it; it is code, not data

A plugin under `MONITORS_DIR` is the **user's own local code** — the same trust
level as a policy or profile they authored — imported and executed in-process.
It is the *user* who places the file there. It is never loaded from an analysed
file, a sample's bytes, or the network. CLAUDE.md §9 forbids treating *shared or
downloaded* data as code; a plugin is neither. Official/shared monitor packs (a
future feature) will be **signed** before they are trusted this way; until then
this loader only reads the local folder.

**Stop vs. annotate authority.** By default a plugin is *annotate-only*: its
finding is shown as a non-evidence `[sandbox] note:` hint and never stops the run
or moves the verdict (invariant 5). A plugin earns kill authority only by
explicitly defining a `stop()` method on its class (`_has_stop_authority()`) —
only then do its findings join the kill path and count as trusted runtime
evidence, exactly like a built-in. The `[sandbox] note:` lines are appended after
the sample-controlled output is sanitized, so a sample can neither forge one nor
promote one into evidence.

**Selection.** Every monitor (built-ins included, by class name) is toggleable,
global or per-instance, via `corebytes settings` and the GUI Settings tab
(invariant 6). The default is **enabled**, so a missing or malformed settings
file never silently hides a monitor; a disabled monitor is always *reported* as
disabled, never dropped silently. Turning a monitor off lowers detection
sensitivity, never what the sandbox allows (invariant 1).

```bash
corebytes settings monitors                            # built-ins + plugins + state + load errors
corebytes settings monitor-disable SnortMonitor        # off globally
corebytes settings monitor-enable  SnortMonitor --instance box-7
```

---

## Fail-closed loading

A plugin folder that cannot import, defines no `Monitor` subclass, or whose
monitor cannot be constructed is **skipped** — analysis continues with the
built-ins and every other valid plugin (invariant 8). `load_errors()` reports
`(folder, why)` for the CLI/GUI to surface, so a broken plugin is visible, not
silent. Even once loaded, a plugin's `scan()` is run inside `_SafeMonitor`
(`registry.py`): an exception from it is caught and read as "no finding this
scan", so a buggy plugin can never crash the detonation it is meant to observe
(the built-ins run unwrapped — they are our own code, and a bug in them should
surface in tests). Folder names are bounded (`1..64` ascii `[A-Za-z0-9-_]`) and
the scan is capped at `_MAX_PLUGINS` folders, so a crafted name or a folder
stuffed with entries cannot stall analysis start.

**Related docs:** [monitoring (built-ins, handler, contract)](monitoring.md) ·
[settings (monitor selection)](../config/settings.md)
