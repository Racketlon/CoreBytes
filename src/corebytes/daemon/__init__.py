"""The per-user CoreBytes daemon (CoreBytes 2.0, Phase 2).

``corebytes daemon`` is an **unprivileged** background service: it watches the
user's download folders and runs a *static-only* triage on each new file, then
surfaces the result as a desktop notification. It is deliberately limited by the
same invariants as the rest of CoreBytes:

* It **never detonates** (CLAUDE.md invariant 2): the human still runs the full
  analysis / sandbox detonation from the GUI or CLI.
* It **never reaches the network** (invariant 10): triage is local YARA /
  entropy / IoC only; VirusTotal and Hybrid Analysis stay opt-in, human-driven.
* It **reuses the shared services** (invariant 6): the same ``Engine`` static
  stage and the same ``cli.verdict`` rule the CLI uses - it reimplements no
  analysis and decides no verdict of its own.
* It **fails closed / soft**: a static-clean triage is reported as "no red
  flags", never "safe", and one unreadable or malformed file is logged and
  skipped rather than crashing the service.

The privileged work (sandbox setup, cgroups) lives in the separate root
``corebytes helper``; the daemon is a normal user process and talks to that
helper over the local socket only once that privileged path is built.
"""

from corebytes.daemon.service import run

__all__ = ["run"]
