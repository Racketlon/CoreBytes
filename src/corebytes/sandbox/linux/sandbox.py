"""
Linux Sandbox Module

Checks if the sandbox folder exists for Linux, generates
a profile for the given file and executes untrusted code in the sandbox.
"""

import subprocess
from pathlib import Path

from corebytes.config.configs import (
    LINUX_SANDBOX_CONFIG_FOLDER,
    LINUX_SANDBOX_DEFAULT_PROFILE,
)


class LinuxSandbox:
    """
    A sandbox for running Linux executables using Firejail.
    """

    def __init__(self, config_folder: Path = LINUX_SANDBOX_CONFIG_FOLDER):
        """
        Initializes the LinuxSandbox with the specified configuration folder.
        """
        self.config_folder = config_folder
        self.profile = LINUX_SANDBOX_DEFAULT_PROFILE

    def check_folder_exists(self) -> None:
        """
        Checks if the configuration folder exists, creating it if it does not.
        """
        if not self.config_folder.exists():
            self.config_folder.mkdir(parents=True)

    def generate_profile(self, file_name: str, profile: str | None = None) -> None:
        """
        Generates a Firejail profile for the specified file name and profile string.
        """
        self.check_folder_exists()
        if profile is not None:
            self.profile = profile

        profile_path = self.config_folder / f"{file_name}.profile"
        with open(profile_path, "w") as f:
            f.write(self.profile)

    def run_sandbox(self, file_path: Path) -> int:
        """
        Runs the sandbox for the specified file path, returning the exit code.
        """
        profile_path = str(self.config_folder / f"{file_path.name}.profile")
        if not file_path.exists():
            raise FileNotFoundError(f"Executable {file_path} not found")

        print(f"Running sandbox for {file_path}")

        self.process = subprocess.Popen(
            [
                "firejail",
                f"--profile={profile_path}",
                file_path,
            ]
        )
        self.process.wait()
        return self.process.returncode
