"""Fail-closed Python client for the privileged CoreBytes helper.

This module owns the Python side of the Python <-> Rust-helper boundary. The
helper (``corebytes-helper --serve``) runs as root and applies cgroup v2
resource limits to sandbox instances; this client is how the unprivileged app
(daemon, GUI, CLI) asks it to. It speaks the same versioned, one-object-per-
message JSON protocol as ``corebytes_schema::helper``.

The client never decides anything (invariants 4, 9): it carries a typed request
to the helper and returns the helper's own outcome. Every method **fails
closed** - any transport error, protocol-version mismatch, refusal or error
outcome raises, and a caller that cannot get a clean success from the helper
must treat the sandbox as unavailable and refuse to run the sample, never fall
back to running it unconfined (invariant 8).
"""

from __future__ import annotations

import json
import socket
from typing import Any

from corebytes.config.configs import HELPER_TIMEOUT_SECONDS
from corebytes.config.constants import HELPER_PROTOCOL_VERSION, HELPER_SOCKET_PATH

# A hard cap on the helper's reply so a misbehaving or spoofed peer cannot make
# the client read without bound. The helper's answers are tiny; this is slack.
_MAX_RESPONSE_BYTES = 1024 * 1024


class HelperError(Exception):
    """The helper refused, errored, or spoke a protocol we do not understand.

    Raised for a refusal, an error outcome, or any response the client cannot
    trust (bad JSON, wrong protocol version, missing outcome). The caller treats
    it as "the privileged operation did not happen" and fails closed.
    """


class HelperUnavailable(HelperError):
    """The helper socket could not be reached.

    A subclass of :class:`HelperError` so a caller that just wants "did it work"
    can catch one type, while a caller that wants to tell "not installed /not
    running" from "refused" can catch this specifically.
    """


class HelperClient:
    """Speaks the versioned request/response menu to ``corebytes-helper``.

    One short-lived connection is made per call: connect, send one request,
    read one response, close. The client holds no state between calls, so it is
    safe to construct once and reuse.
    """

    def __init__(
        self,
        socket_path: str = HELPER_SOCKET_PATH,
        timeout: float = HELPER_TIMEOUT_SECONDS,
    ) -> None:
        """Create a client bound to a helper socket.

        Args:
            socket_path (str): Path of the helper's Unix socket. Defaults to the
                system socket in ``constants.HELPER_SOCKET_PATH``.
            timeout (float): Seconds to wait on connect and on each read before
                failing closed. Defaults to ``HELPER_TIMEOUT_SECONDS``.

        Returns:
            None.
        """
        self._socket_path = socket_path
        self._timeout = timeout

    # --- read-only operations -------------------------------------------------

    def version(self) -> dict[str, Any]:
        """Ask the helper for its version and protocol.

        Returns:
            dict[str, Any]: The ``version`` outcome (``helper_version``,
            ``protocol_version``).

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The response could not be trusted.
        """
        return self._call({"type": "version"})

    def ping(self) -> dict[str, Any]:
        """Check the helper is alive.

        Returns:
            dict[str, Any]: The ``pong`` outcome.

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The response could not be trusted.
        """
        return self._call({"type": "ping"})

    def status(self) -> list[dict[str, Any]]:
        """List the sandbox instances the helper currently manages.

        Returns:
            list[dict[str, Any]]: One ``{"instance", "running"}`` entry per
            managed instance (possibly empty).

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The response could not be trusted.
        """
        outcome = self._call({"type": "status"})
        instances = outcome.get("instances", [])
        return instances if isinstance(instances, list) else []

    # --- state-changing operations -------------------------------------------

    def start_sandbox(
        self, instance: str, memory_bytes: int, pids: int, cpu_percent: int
    ) -> dict[str, Any]:
        """Create a sandbox instance's cgroup and apply resource limits.

        Args:
            instance (str): The instance id (the helper re-validates it).
            memory_bytes (int): Memory cap in bytes.
            pids (int): Maximum number of processes.
            cpu_percent (int): CPU cap as a percentage of one core.

        Returns:
            dict[str, Any]: The ``ok`` outcome.

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The helper refused or errored, or the response could
                not be trusted.
        """
        return self._call(
            {
                "type": "start_sandbox",
                "instance": instance,
                "limits": self._limits(memory_bytes, pids, cpu_percent),
            }
        )

    def set_limits(
        self, instance: str, memory_bytes: int, pids: int, cpu_percent: int
    ) -> dict[str, Any]:
        """Adjust an existing instance's resource limits.

        Args:
            instance (str): The instance id.
            memory_bytes (int): New memory cap in bytes.
            pids (int): New maximum number of processes.
            cpu_percent (int): New CPU cap as a percentage of one core.

        Returns:
            dict[str, Any]: The ``ok`` outcome.

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The helper refused or errored, or the response could
                not be trusted.
        """
        return self._call(
            {
                "type": "set_limits",
                "instance": instance,
                "limits": self._limits(memory_bytes, pids, cpu_percent),
            }
        )

    def attach_process(self, instance: str, pid: int) -> dict[str, Any]:
        """Migrate a caller-owned process into an instance's cgroup.

        The unprivileged box owner cannot move a process into the capped cgroup
        itself (cgroup v2 blocks a cross-hierarchy migration without write access
        to the common ancestor), so the helper does it - but only after checking
        that ``pid`` belongs to this caller. The launcher uses this to place the
        box's top process in the cgroup before it execs the app.

        Args:
            instance (str): The instance id whose cgroup the process joins.
            pid (int): The process id to migrate (must be this caller's own).

        Returns:
            dict[str, Any]: The ``ok`` outcome.

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The helper refused (not the caller's process), errored
                (no such process), or the response could not be trusted.
        """
        return self._call(
            {"type": "attach_process", "instance": instance, "pid": int(pid)}
        )

    def stop_sandbox(self, instance: str) -> dict[str, Any]:
        """Remove a sandbox instance's cgroup.

        Args:
            instance (str): The instance id.

        Returns:
            dict[str, Any]: The ``ok`` outcome.

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The helper refused or errored, or the response could
                not be trusted.
        """
        return self._call({"type": "stop_sandbox", "instance": instance})

    # --- internals ------------------------------------------------------------

    @staticmethod
    def _limits(memory_bytes: int, pids: int, cpu_percent: int) -> dict[str, int]:
        """Build the limits object, coercing each field to a plain int.

        Args:
            memory_bytes (int): Memory cap in bytes.
            pids (int): Maximum number of processes.
            cpu_percent (int): CPU cap as a percentage of one core.

        Returns:
            dict[str, int]: The ``limits`` sub-object for a request. Bounds are
            the helper's job; the client only forwards well-typed numbers.
        """
        return {
            "memory_bytes": int(memory_bytes),
            "pids": int(pids),
            "cpu_percent": int(cpu_percent),
        }

    def _call(self, op: dict[str, Any]) -> dict[str, Any]:
        """Send one operation and return its trusted outcome.

        Args:
            op (dict[str, Any]): The ``op`` object (its ``type`` and fields).

        Returns:
            dict[str, Any]: The outcome object for a non-error, non-refused
            response.

        Raises:
            HelperUnavailable: The socket could not be reached.
            HelperError: The helper refused or errored, or the response could
                not be trusted.
        """
        request = {"protocol_version": HELPER_PROTOCOL_VERSION, "op": op}
        raw = self._round_trip(json.dumps(request).encode("utf-8"))
        return self._parse(raw)

    def _round_trip(self, payload: bytes) -> bytes:
        """Connect, send one request, read one bounded response, close.

        Args:
            payload (bytes): The encoded request.

        Returns:
            bytes: The raw response.

        Raises:
            HelperUnavailable: The socket could not be reached or timed out.
            HelperError: The response exceeded the size cap.
        """
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self._timeout)
                sock.connect(self._socket_path)
                sock.sendall(payload)
                # Half-close so the helper sees EOF and answers.
                sock.shutdown(socket.SHUT_WR)
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > _MAX_RESPONSE_BYTES:
                        raise HelperError("helper response exceeded size cap")
                return b"".join(chunks)
        except OSError as exc:
            # Connection refused, missing socket, permission denied or timeout:
            # the helper is not reachable, so fail closed.
            raise HelperUnavailable(f"helper socket unreachable: {exc}") from exc

    def _parse(self, raw: bytes) -> dict[str, Any]:
        """Validate a response and return its outcome, or raise.

        Args:
            raw (bytes): The raw response bytes.

        Returns:
            dict[str, Any]: The outcome object for a trusted, non-error,
            non-refused response.

        Raises:
            HelperError: The JSON is unparseable, is not an object, carries the
                wrong protocol version, has no outcome, or reports a refusal or
                error.
        """
        try:
            message = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise HelperError("helper sent an unparseable response") from exc
        if not isinstance(message, dict):
            raise HelperError("helper response was not an object")

        # A protocol-version mismatch is a parse error, never "proceed anyway"
        # (invariant 9): the two sides disagree on the contract.
        version = message.get("protocol_version")
        if version != HELPER_PROTOCOL_VERSION:
            raise HelperError(
                f"helper protocol mismatch: {version!r} != {HELPER_PROTOCOL_VERSION}"
            )

        outcome = message.get("outcome")
        if not isinstance(outcome, dict):
            raise HelperError("helper response had no outcome")

        kind = outcome.get("kind")
        if kind == "error":
            raise HelperError(
                f"helper error [{outcome.get('code')}]: {outcome.get('message')}"
            )
        if kind == "refused":
            raise HelperError(
                f"helper refused {outcome.get('operation')!r}: {outcome.get('reason')}"
            )
        return outcome
