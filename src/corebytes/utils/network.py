"""
Network Module

Provides internet connectivity checks used by OSINT and dynamic
analysis stages.  Uses a simple socket-based probe against a
well-known DNS server so no external library is required.
"""

import socket

from corebytes.config.configs import NETWORK_CONNECTIVITY_TIMEOUT


class Network:
    """
    Network connectivity checker.

    Engine and OSINT stages call check_internet() before making
    API requests so they can return early ("No Internet") instead
    of hanging on a timeout.

    """

    def __init__(self) -> None:
        pass

    def check_internet(self, timeout: int = None) -> bool:
        """
        Probe for internet connectivity by connecting to Google DNS.

        UDP port 53 (DNS) is used because it is almost never blocked
        on any network and the probe requires minimal data transfer.

        Args:
            timeout (int): Connection timeout in seconds (default 2).

        Returns:
            True if the probe succeeded, False on any OSError.

        """
        if timeout is None:
            timeout = NETWORK_CONNECTIVITY_TIMEOUT

        try:
            socket.setdefaulttimeout(timeout)
            socket.create_connection(("8.8.8.8", 53))
            return True
        except OSError:
            return False
