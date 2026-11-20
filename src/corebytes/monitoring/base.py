"""
Contracts every runtime monitor implements.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class MonitorFinding:
    """
    A single behaviour hit reported by a monitor.

    The sandbox maps a finding directly to a kill decision, and the
    verdict layer shows the reason to the user - so `reason` is written
    in plain user language ("tried to open a connection to the
    internet"), never in signal-table jargon.

    Attributes:
        reason (str): Plain-language reason the user sees.
        matched (str): The exact output text that triggered the hit,
            useful for debugging a pattern that fires too often.

    """

    reason: str
    matched: str


class Monitor(ABC):
    """
    One detector of the runtime monitoring system.

    A monitor is a pure scanner: it takes an output tail and reports a
    finding or None. It holds no process handle, no kill authority and
    no platform dependency, which are the properties that let new
    detectors (snort output, ETW output, ...) join without touching the
    sandbox.

    """

    @abstractmethod
    def scan(self, tail: str) -> MonitorFinding | None:
        """
        Inspect the recent output tail and report suspicious behaviour.

        Args:
            tail (str): The most recent output of the sample (with some
                previous context, up to a few kilobytes).

        Returns:
            MonitorFinding | None: The first finding the detector sees,
                or None when the tail looks harmless.

        """
