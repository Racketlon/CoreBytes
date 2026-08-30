"""
Test cases for the LinuxSandbox class.
"""

from pathlib import Path

from corebytes.sandbox.handler import SandboxHandler
from corebytes.sandbox.linux.sandbox import (
    LINUX_SANDBOX_CONFIG_FOLDER,
    LINUX_SANDBOX_DEFAULT_PROFILE,
)


class TestLinuxSandbox:
    """
    Test cases for the LinuxSandbox class.
    """

    def test_init(self):
        """
        Test the initialization of the LinuxSandbox class.
        """
        sandbox_handler = SandboxHandler(LINUX_SANDBOX_CONFIG_FOLDER, "Linux")
        assert sandbox_handler.os == "Linux"
        assert (
            sandbox_handler.linux_sandbox.config_folder == LINUX_SANDBOX_CONFIG_FOLDER
        )
        assert sandbox_handler.linux_sandbox.profile == LINUX_SANDBOX_DEFAULT_PROFILE

    def test_generate_profile(self):
        """
        Test the generation of a profile for the LinuxSandbox class.
        """
        sandbox_handler = SandboxHandler(LINUX_SANDBOX_CONFIG_FOLDER, "Linux")
        sandbox_handler.generate_profile(file_name="firefox")
        assert (Path(LINUX_SANDBOX_CONFIG_FOLDER) / "firefox.profile").exists()

    def test_run_sandbox(self):
        """
        Test the running of a sandbox for the LinuxSandbox class.
        """
        sandbox_handler = SandboxHandler(LINUX_SANDBOX_CONFIG_FOLDER, "Linux")
        result = sandbox_handler.run_sandbox(file_path=Path("/usr/bin/firefox"))
        # 143 is the exit code for a sandboxed process, 0 is the exit code for running in the sandbox
        assert result == 143
