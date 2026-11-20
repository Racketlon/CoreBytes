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
from corebytes.sandbox.windows.sandbox import WindowsSandbox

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

    def test_windows_bridges_to_the_box_sandbox(self, tmp_path):
        """
        The Windows PE branch dispatches into the Sandboxie runner.
        """
        handler = SandboxHandler("Windows")
        assert isinstance(handler.sandbox, WindowsSandbox)
        assert handler.sandbox.config_folder == SANDBOX_CONFIG_FOLDER
        # A real companion policy in the user's config folder is none of this
        # test's business; resolve from an empty folder instead.
        handler.sandbox.config_folder = tmp_path
        # The Linux box's answer stays -1 here because this Linux host
        # has no Start.exe: the honest launch-failure bookkeeping.
        assert handler.run_sandbox(Path("/usr/bin/firefox")) == -1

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
