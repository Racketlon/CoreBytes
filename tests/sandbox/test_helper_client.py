"""Tests for the fail-closed Python helper client.

Each test stands up a tiny in-process Unix-socket server that returns a canned
response, so the client is exercised against the real wire format without the
Rust binary. The focus is the fail-closed contract: anything the client cannot
fully trust must raise, never return a value a caller could mistake for success.
"""

import json
import socket
import tempfile
import threading
from pathlib import Path

import pytest

from corebytes.config.constants import HELPER_PROTOCOL_VERSION
from corebytes.sandbox.helper_client import (
    HelperClient,
    HelperError,
    HelperUnavailable,
)


def _socket_path() -> Path:
    """A short-lived socket path well under the AF_UNIX length limit."""
    return Path(tempfile.mkdtemp(prefix="cbh")) / "s"


def _serve_once(path: Path, response: bytes) -> threading.Thread:
    """Bind, accept one connection, drain the request, send ``response``."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)

    def run() -> None:
        conn, _ = server.accept()
        with conn:
            while conn.recv(4096):
                pass  # drain the request to EOF
            conn.sendall(response)
            conn.shutdown(socket.SHUT_WR)
        server.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def _response(outcome: dict, protocol_version: int = HELPER_PROTOCOL_VERSION) -> bytes:
    """Encode a full helper response envelope."""
    return json.dumps(
        {"protocol_version": protocol_version, "outcome": outcome}
    ).encode("utf-8")


def _client(path: Path) -> HelperClient:
    return HelperClient(socket_path=str(path), timeout=5.0)


def test_version_round_trips() -> None:
    path = _socket_path()
    _serve_once(
        path,
        _response(
            {"kind": "version", "helper_version": "0.1.0", "protocol_version": 1}
        ),
    )
    outcome = _client(path).version()
    assert outcome["kind"] == "version"
    assert outcome["helper_version"] == "0.1.0"


def test_status_returns_the_instance_list() -> None:
    path = _socket_path()
    _serve_once(
        path,
        _response(
            {"kind": "status", "instances": [{"instance": "run-01", "running": True}]}
        ),
    )
    instances = _client(path).status()
    assert instances == [{"instance": "run-01", "running": True}]


def test_start_sandbox_ok_is_returned() -> None:
    path = _socket_path()
    _serve_once(
        path,
        _response({"kind": "ok", "operation": "start_sandbox", "instance": "run-01"}),
    )
    outcome = _client(path).start_sandbox("run-01", 1 << 30, 128, 25)
    assert outcome["operation"] == "start_sandbox"


def test_attach_process_sends_pid_and_returns_ok() -> None:
    path = _socket_path()
    captured: dict = {}

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)

    def run() -> None:
        conn, _ = server.accept()
        with conn:
            chunks = []
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            captured["request"] = json.loads(b"".join(chunks))
            conn.sendall(
                _response(
                    {"kind": "ok", "operation": "attach_process", "instance": "run-01"}
                )
            )
            conn.shutdown(socket.SHUT_WR)
        server.close()

    threading.Thread(target=run, daemon=True).start()

    outcome = _client(path).attach_process("run-01", 4242)
    assert outcome["operation"] == "attach_process"
    # The request carried the exact op, instance and pid.
    assert captured["request"]["op"] == {
        "type": "attach_process",
        "instance": "run-01",
        "pid": 4242,
    }


def test_refused_raises_helper_error() -> None:
    path = _socket_path()
    _serve_once(
        path,
        _response(
            {"kind": "refused", "operation": "start_sandbox", "reason": "not enabled"}
        ),
    )
    with pytest.raises(HelperError):
        _client(path).start_sandbox("run-01", 1 << 30, 1, 1)


def test_error_outcome_raises_helper_error() -> None:
    path = _socket_path()
    _serve_once(
        path,
        _response({"kind": "error", "code": "invalid_argument", "message": "bad id"}),
    )
    with pytest.raises(HelperError):
        _client(path).stop_sandbox("run-01")


def test_protocol_mismatch_fails_closed() -> None:
    path = _socket_path()
    # A newer/older helper envelope version must never be treated as success.
    _serve_once(
        path,
        _response({"kind": "pong"}, protocol_version=HELPER_PROTOCOL_VERSION + 1),
    )
    with pytest.raises(HelperError):
        _client(path).ping()


def test_unparseable_response_fails_closed() -> None:
    path = _socket_path()
    _serve_once(path, b"this is not json")
    with pytest.raises(HelperError):
        _client(path).version()


def test_missing_socket_is_unavailable() -> None:
    # No server at all: connecting fails, and the client fails closed.
    missing = _socket_path()  # directory exists, socket does not
    with pytest.raises(HelperUnavailable):
        _client(missing).version()
