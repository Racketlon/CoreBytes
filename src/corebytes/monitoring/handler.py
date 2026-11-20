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

    """

    def __init__(self, monitors: list[Monitor]) -> None:
        """
        Build a handler from an ordered list of detectors.

        Args:
            monitors (list[Monitor]): Detectors in priority order; the
                first finding wins and stops the scan.

        """
        self._monitors = monitors

    def scan(self, tail: str) -> MonitorFinding | None:
        """
        Scan a recent output chunk through every detector.

        Args:
            tail (str): Combined recent output of the sample, decoded.

        Returns:
            MonitorFinding | None: The first finding reported by any
                detector, or None when the output looks harmless.

        """
        for monitor in self._monitors:
            finding = monitor.scan(tail)
            if finding is not None:
                return finding
        return None
