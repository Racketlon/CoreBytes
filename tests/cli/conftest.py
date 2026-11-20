"""
Shared setup for the CLI test suite.
The CLI modules import corebytes.ai.ai, which imports the ``ollama``
package at module level even when no model is ever called. Ollama is an
optional runtime dependency, so when it is missing we install a minimal
stub: importing the CLI must not require a running model, and the tests
never want to reach one anyway.
"""

import io
import sys
import types

import pytest
from rich.console import Console

try:
    # Probe only: the stub below replaces the module when it is absent.
    __import__("ollama")
except ImportError:
    _stub = types.ModuleType("ollama")

    class _ChatResponse:
        """
        Stand-in for ``ollama.ChatResponse``.
        """

    def _chat():
        raise RuntimeError("ollama.chat() called from a test")

    _stub.ChatResponse = _ChatResponse
    _stub.chat = _chat
    sys.modules["ollama"] = _stub


@pytest.fixture
def capture(monkeypatch):
    """
    Redirect a CLI module's console to a buffer and return that buffer.
    Each CLI module imported the shared rich console by name, so patching
    ``module.console`` swaps the output only for the module under test.
    """

    def _capture(module):
        buffer = io.StringIO()
        monkeypatch.setattr(
            module,
            "console",
            Console(file=buffer, force_terminal=False, width=200, no_color=True),
        )
        return buffer

    return _capture
