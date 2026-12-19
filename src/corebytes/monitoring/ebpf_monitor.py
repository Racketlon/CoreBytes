"""eBPF intrusion monitor: watch a box's process tree and log the evidence.

Phase 4 kernel tracer, Python side. The Rust tracer (``rust/corebytes_ebpf``)
emits one trusted ``CB_EXEC`` marker line per execve in a watched cgroup; this
module turns that stream into evidence. It:

* scans each line with the :class:`~corebytes.monitoring.signals.SignalMonitor`
  built from ``configs.LINUX_SANDBOX_EBPF`` -- the high-precision intrusion rows
  (a web process spawning a shell, a reverse-shell tool, a priv-esc recon run,
  a sudo/su attempt, a compiler, a downloader);
* writes an append-only **evidence log**: every event, every alert, timestamped,
  plus a summary -- so that after an attack there is a record of exactly what
  ran inside the box and what the monitor flagged.

Trust and authority (CLAUDE.md invariants):

* The lines are trusted markers from the kernel through our tracer, never the
  sample's stdout (invariant 3): the reader only ever reads the tracer's own
  pipe, and each rule anchors at the ``CB_EXEC`` line head.
* This is an ALERT/annotate monitor, not a verdict engine. It records and (if a
  notifier is given) raises an alert; it never sets a trusted static marker and
  never on its own moves a verdict (invariants 4, 5). For an app box there is no
  detonation verdict to move -- the value is the logged evidence and the alert.
* The privileged part -- launching the tracer as root scoped to the box cgroup
  -- is injected as a command (:meth:`run`), so it can move behind a fixed-menu
  helper op (invariant 11) without changing this module. The GUI never runs as
  root; the helper will.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from corebytes.config.configs import LINUX_SANDBOX_EBPF
from corebytes.monitoring.base import MonitorFinding
from corebytes.monitoring.signals import SignalMonitor

# Only lines the tracer marks as its own are considered. Anchored so a process
# name or path a sample controls cannot smuggle in a fake event: the reader
# already reads only the tracer's pipe, this is defence in depth. The tracer
# emits three markers: CB_EXEC (a process ran a program), CB_CONNECT (a process
# opened an outbound connection -- the C2/exfil/pivot side) and CB_NS (a process
# created or joined a namespace -- the kernel-escape side).
_EVENT_PREFIXES = ("CB_EXEC ", "CB_CONNECT ", "CB_NS ")


@dataclass
class EbpfEvidence:
    """The running record of one eBPF monitoring session.

    Attributes:
        events (int): Count of ``CB_EXEC`` events seen.
        alerts (list): ``(timestamp, MonitorFinding, event_line)`` per alert.
        binaries (set): Distinct exec paths seen, for the summary.
    """

    events: int = 0
    alerts: list[tuple[float, MonitorFinding, str]] = field(default_factory=list)
    binaries: set[str] = field(default_factory=set)


def cgroup_id_for_path(cgroup_path: str | Path) -> int:
    """Return the cgroup v2 id the kernel reports for a cgroup directory.

    ``bpf_get_current_cgroup_id()`` returns the cgroup's kernfs node id, which
    for cgroup v2 is the inode number of its directory under the cgroup2 mount.
    The tracer filters on this value, so the monitor passes it in.

    Args:
        cgroup_path (str | Path): The instance's cgroup directory, e.g.
            ``/sys/fs/cgroup/corebytes.slice/<instance>``.

    Returns:
        int: The cgroup id (the directory's inode number).

    Raises:
        OSError: If the path cannot be stat'd (fail closed: the caller must not
            then run the tracer unfiltered).
    """
    return os.stat(cgroup_path).st_ino


def kill_cgroup(cgroup_path: str | Path) -> None:
    """Kill every process in a cgroup v2 subtree -- the contain-on-detect action.

    Writes ``1`` to the cgroup's ``cgroup.kill`` file, which SIGKILLs the whole
    subtree atomically (kernel >= 5.14). This stops the box and every process an
    intruder started in it. The caller must be privileged enough to write that
    file -- the monitor already runs as root to load eBPF.

    Args:
        cgroup_path (str | Path): The box's cgroup v2 directory.

    Raises:
        OSError: If the kill file cannot be written. Propagated to the monitor,
            which records it as ``CONTAIN-FAILED`` and keeps logging evidence
            rather than crashing.
    """
    (Path(cgroup_path) / "cgroup.kill").write_text("1", encoding="utf-8")


class EbpfIntrusionMonitor:
    """Scan a ``CB_EXEC`` stream for intrusion signals and log the evidence."""

    def __init__(
        self,
        evidence_log: str | Path,
        signals: list[tuple[str, str]] | None = None,
        clock: Callable[[], float] = time.time,
        notifier: Callable[[MonitorFinding, str], None] | None = None,
        contain: Callable[[], None] | None = None,
    ) -> None:
        """Build a monitor writing to ``evidence_log``.

        Args:
            evidence_log (str | Path): File the event/alert record is appended
                to. Its parent directory must exist.
            signals (list | None): ``(regex, reason)`` rows; defaults to the
                Linux eBPF table (``LINUX_SANDBOX_EBPF`` without the intent
                column).
            clock (Callable): Returns the current time; injectable for tests.
            notifier (Callable | None): Called ``(finding, event_line)`` on each
                alert, for a future notify/honeypot hook. Optional.
            contain (Callable | None): Opt-in containment action, called once on
                the first finding to stop the box (detect -> contain). Injected
                so the policy -- a direct cgroup kill here, a helper
                ``stop_sandbox`` call in the product (invariant 11) -- lives
                outside this scanner. ``None`` leaves the monitor detection-only.
        """
        rows = (
            signals
            if signals is not None
            else [(r, why) for r, why, _ in LINUX_SANDBOX_EBPF]
        )
        self._monitor = SignalMonitor(rows)
        self._log_path = Path(evidence_log)
        self._clock = clock
        self._notifier = notifier
        self._contain = contain
        # Containment fires at most once; after it the box is gone.
        self._contained = False
        self.evidence = EbpfEvidence()

    def consume(self, lines: Iterable[str]) -> list[MonitorFinding]:
        """Process tracer output lines: log each event, alert on a match.

        Pure with respect to the process (it takes already-read lines), so it is
        the host-testable core. Each ``CB_EXEC`` line is appended to the evidence
        log and scanned on its own; a match is recorded as an alert and passed to
        the notifier if one was given. Non-event lines (the tracer's own stderr
        banner would not reach here) are ignored.

        Args:
            lines (Iterable[str]): Lines from the tracer's stdout.

        Returns:
            list[MonitorFinding]: Findings raised during this call, in order.
        """
        found: list[MonitorFinding] = []
        with self._log_path.open("a", encoding="utf-8") as log:
            for raw in lines:
                line = raw.rstrip("\n")
                if not line.startswith(_EVENT_PREFIXES):
                    continue
                now = self._clock()
                self.evidence.events += 1
                self._remember_binary(line)
                log.write(f"{self._stamp(now)} EVENT {line}\n")
                # Scan this single event line; the rows are ^CB_EXEC anchored.
                finding = self._monitor.scan(line)
                if finding is not None:
                    self.evidence.alerts.append((now, finding, line))
                    log.write(f"{self._stamp(now)} ALERT {finding.reason} :: {line}\n")
                    found.append(finding)
                    if self._notifier is not None:
                        self._notifier(finding, line)
                    # Detect -> contain: the first finding stops the box, when a
                    # containment action was supplied. Acts on a trusted marker
                    # (a CB_ event), never a sample's own output (invariant 3);
                    # it strengthens confinement, so it never conflicts with the
                    # "no auto-yes" rule. Best-effort: a containment failure is
                    # logged, never raised, so evidence keeps flowing.
                    if self._contain is not None and not self._contained:
                        self._contained = True
                        try:
                            self._contain()
                            log.write(
                                f"{self._stamp(now)} CONTAIN stopped the box "
                                f"after: {finding.reason}\n"
                            )
                        except Exception as error:  # noqa: BLE001 - log, continue
                            log.write(f"{self._stamp(now)} CONTAIN-FAILED {error}\n")
            log.flush()
        return found

    def run(
        self,
        cgroup_id: int,
        tracer_argv: list[str],
        extra_env: dict[str, str] | None = None,
        duration: float | None = None,
    ) -> EbpfEvidence:
        """Launch the tracer scoped to ``cgroup_id`` and consume its output.

        The process plumbing around :meth:`consume`. The tracer is launched from
        ``tracer_argv`` (e.g. ``["sudo", "-n", "/path/corebytes-tracer"]``), with
        ``COREBYTES_TARGET_CGROUP`` set so the kernel side filters to the box's
        tree. The privileged launch is the caller's choice of argv, so it can
        later become a helper call without touching this loop (invariant 11).

        Args:
            cgroup_id (int): The cgroup id to scope the tracer to; never 0 here
                (0 would trace the whole host -- fail closed in the caller).
            tracer_argv (list[str]): The command that runs the tracer binary.
            extra_env (dict | None): Extra environment for the tracer.
            duration (float | None): Stop after this many seconds; None runs
                until the tracer exits or the process is interrupted.

        Returns:
            EbpfEvidence: The session record (also written to the evidence log).

        Raises:
            ValueError: If ``cgroup_id`` is 0 (refuse to trace the whole host).
        """
        if cgroup_id == 0:
            # Fail closed: an unscoped tracer would watch every process on the
            # host, not the box (invariant: only the sandboxed tree).
            raise ValueError("refusing to run the tracer unscoped (cgroup_id 0)")

        env = dict(os.environ)
        env["COREBYTES_TARGET_CGROUP"] = str(cgroup_id)
        if extra_env:
            env.update(extra_env)

        self._header(cgroup_id)
        started = self._clock()
        proc = subprocess.Popen(
            tracer_argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            text=True,
            bufsize=1,
        )
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                self.consume([line])
                if duration is not None and self._clock() - started >= duration:
                    break
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self._summary()
        return self.evidence

    def _remember_binary(self, line: str) -> None:
        """Record the exec path from a ``CB_EXEC`` line, for the summary."""
        marker = " file="
        idx = line.find(marker)
        if idx != -1:
            self.evidence.binaries.add(line[idx + len(marker) :].split()[0])

    def _stamp(self, when: float) -> str:
        """Format a timestamp for the evidence log (UTC ISO-8601 seconds)."""
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))

    def _header(self, cgroup_id: int) -> None:
        """Write the session header to the evidence log."""
        with self._log_path.open("a", encoding="utf-8") as log:
            log.write(
                f"{self._stamp(self._clock())} START eBPF intrusion monitor "
                f"cgroup={cgroup_id}\n"
            )

    def _summary(self) -> None:
        """Write the closing summary (counts, binaries, alerts) to the log."""
        with self._log_path.open("a", encoding="utf-8") as log:
            log.write(
                f"{self._stamp(self._clock())} SUMMARY events={self.evidence.events} "
                f"alerts={len(self.evidence.alerts)} "
                f"binaries={len(self.evidence.binaries)}\n"
            )


def main(argv: list[str] | None = None) -> int:
    """Run the eBPF intrusion monitor from the command line.

    Resolves the cgroup id from its directory, then launches the tracer scoped to
    it and logs the evidence. Must run with privilege to load eBPF (root, or
    CAP_BPF + CAP_PERFMON); in the product this launch moves behind the helper.

    Args:
        argv (list[str] | None): Arguments, defaulting to ``sys.argv[1:]``.

    Returns:
        int: Process exit code (0 on a clean run, 2 on a usage/precondition
            error -- fail closed, never trace unscoped).
    """
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        prog="corebytes.monitoring.ebpf_monitor",
        description="Watch a box's cgroup with the eBPF tracer and log the evidence.",
    )
    parser.add_argument(
        "--cgroup",
        required=True,
        help="the box's cgroup v2 directory (e.g. "
        "/sys/fs/cgroup/corebytes.slice/<instance>)",
    )
    parser.add_argument(
        "--tracer", required=True, help="path to the corebytes-tracer binary"
    )
    parser.add_argument("--log", required=True, help="evidence log file to append to")
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="stop after N seconds (default: until interrupted)",
    )
    parser.add_argument(
        "--contain",
        action="store_true",
        help="stop the box (kill its cgroup) on the first intrusion finding",
    )
    args = parser.parse_args(argv)

    try:
        cgroup_id = cgroup_id_for_path(args.cgroup)
    except OSError as error:
        # Fail closed: without a cgroup id we would have to trace the whole host.
        print(f"cannot read cgroup {args.cgroup!r}: {error}", file=sys.stderr)
        return 2

    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # Opt-in containment: kill the box's cgroup on the first finding.
    contain = (lambda: kill_cgroup(args.cgroup)) if args.contain else None
    monitor = EbpfIntrusionMonitor(log_path, contain=contain)
    try:
        evidence = monitor.run(cgroup_id, [args.tracer], duration=args.duration)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    print(
        f"events={evidence.events} alerts={len(evidence.alerts)} "
        f"binaries={len(evidence.binaries)} -> {log_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
