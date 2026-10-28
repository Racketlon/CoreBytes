"""
Tests for the Sandbox Handler module.

We test that the handler dispatches the platform sandbox from the OS
name and reports the fallback code when no platform branch exists.
"""

import shutil
from pathlib import Path

import pytest

from corebytes.config.configs import SANDBOX_CONFIG_FOLDER
from corebytes.sandbox.handler import SandboxHandler
from corebytes.sandbox.linux.sandbox import LinuxSandbox

HAS_BACKEND = bool(shutil.which("bwrap"))


class TestSandboxHandler:
    """
    Tests for the SandboxHandler class.
    """

    def test_init(self):
        """
        The handler stores the OS and resolves the matching platform sandbox.
        """
        handler = SandboxHandler("Linux")
        assert handler.os == "Linux"
        assert isinstance(handler.sandbox, LinuxSandbox)
        assert handler.sandbox.config_folder == SANDBOX_CONFIG_FOLDER
        assert handler.last_output == ""

    def test_windows_is_not_supported(self):
        """
        An OS without a platform branch returns the honest "not supported" code.
        """
        handler = SandboxHandler("Windows")
        assert handler.sandbox is None
        assert handler.run_sandbox(Path("/usr/bin/firefox")) == -2

    def test_unknown_os_returns_error_code(self):
        """
        An unknown operating system returns the same fallback code.
        """
        handler = SandboxHandler("Haiku")
        assert handler.run_sandbox(Path("/usr/bin/firefox")) == -2

    @pytest.mark.skipif(not HAS_BACKEND, reason="no sandbox backend installed")
    def test_runs_linux_sandbox(self):
        """
        A real program runs and the handler returns its exit code.
        """
        handler = SandboxHandler("Linux")
        result = handler.run_sandbox(Path("/bin/echo"), ["handler-alive"])
        assert result == 0
        assert "handler-alive" in handler.last_output
