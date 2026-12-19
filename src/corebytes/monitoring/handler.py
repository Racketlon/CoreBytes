"""
The monitor handler: the streaming front of the monitoring system.
"""

from corebytes.monitoring.base import Monitor, MonitorFinding


class MonitorHandler:
    """
    Aggregates detectors and exposes scan() to a sandbox stream loop.

    The sandbox loop (LinuxSandbox._spawn) knows exactly one interface:
    give a text tail, get a finding or None. Every feature of the
    monitoring system arrives as an additional Monitor at construction
    time - the platform is resolved by the sandbox handler from the
    DetectOS result and the handler is built by
    monitoring.registry.handler_for_platform. A new shared detector
    class can be registered there without changing the sandbox.

    Kill authority is deliberately NOT here. The handler reports; the
    sandbox platform module decides what a finding means for its
    process group (SIGTERM/SIGKILL on Linux, task termination later on
    Windows). This separation is what makes the package reusable on
    both platforms.

    Two monitor groups, two trust levels. **Stopping** monitors (the
    built-in Signal and Honeypot detectors, plus any user plugin that
    declared stop authority with a ``stop()`` method) feed :meth:`scan`:
    their first finding ends the run and becomes trusted evidence.
    **Annotating** monitors (user plugins without ``stop()``) feed
    :meth:`notes`: every finding is collected and shown to the analyst as
    a hint, but it never stops the run and never moves the verdict
    (invariant 5). The split is decided at construction, by the registry,
    from each plugin's declared authority - never by a sample.

    """

    def __init__(
        self,
        monitors: list[Monitor],
        annotating: list[Monitor] | None = None,
    ) -> None:
        """
        Build a handler from its stopping and annotating detectors.

        Args:
            monitors (list[Monitor]): Stopping detectors in priority order;
                the first finding wins, stops the scan and the run.
            annotating (list[Monitor] | None): Observe-only detectors whose
                findings are collected by :meth:`notes` as non-evidence
                hints and never stop the run. Defaults to none.

        """
        self._monitors = monitors
        self._annotating = annotating or []

    def scan(self, tail: str) -> MonitorFinding | None:
        """
        Scan a recent output chunk through every stopping detector.

        Args:
            tail (str): Combined recent output of the sample, decoded.

        Returns:
            MonitorFinding | None: The first finding reported by any
                stopping detector, or None when the output looks harmless.

        """
        for monitor in self._monitors:
            finding = monitor.scan(tail)
            if finding is not None:
                return finding
        return None

    def notes(self, tail: str) -> list[MonitorFinding]:
        """
        Collect hints from the annotate-only detectors, if any.

        Unlike :meth:`scan`, this never stops at the first finding and
        never stops the run: it gathers one finding per annotating monitor
        that matches, so the report can show every observation. The caller
        (the sandbox) runs this once over the final trusted trace and
        appends each as a non-evidence ``[sandbox] note:`` line.

        Args:
            tail (str): The trusted trace stream to scan (never the
                sample's own stdout).

        Returns:
            list[MonitorFinding]: One finding per annotating monitor that
                matched, in monitor order; empty when there are none.

        """
        findings: list[MonitorFinding] = []
        for monitor in self._annotating:
            finding = monitor.scan(tail)
            if finding is not None:
                findings.append(finding)
        return findings
