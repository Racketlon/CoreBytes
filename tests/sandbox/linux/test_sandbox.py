"""
Test cases for the LinuxSandbox class.
"""

from pathlib import Path

from corebytes.sandbox.linux.sandbox import (
    LINUX_SANDBOX_CONFIG_FOLDER,
    LINUX_SANDBOX_DEFAULT_PROFILE,
    LinuxSandbox,
)


class TestLinuxSandbox:
    """
    Test cases for the LinuxSandbox class.
    """

    def test_init(self):
        """
        Test the initialization of the LinuxSandbox class.
        """
        sandbox = LinuxSandbox()
        assert sandbox.config_folder == LINUX_SANDBOX_CONFIG_FOLDER
        assert sandbox.profile == LINUX_SANDBOX_DEFAULT_PROFILE

    def test_generate_profile(self):
        """
        Test the generation of a profile for the LinuxSandbox class.
        """
        sandbox = LinuxSandbox()
        sandbox.generate_profile(file_name="firefox")
        assert (Path(sandbox.config_folder) / "firefox.profile").exists()

    def test_run_sandbox(self):
        """
        Test the running of a sandbox for the LinuxSandbox class.
        """
        sandbox = LinuxSandbox()
        result = sandbox.run_sandbox(file_path=Path("/usr/bin/firefox"))
        assert result == 0
