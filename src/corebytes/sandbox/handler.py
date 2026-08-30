"""
Sandbox Handler Module

Checks if the sandbox folder exists for the given OS, generates
a profile for the given file and executes untrusted code in the sandbox.
"""

from pathlib import Path

from .linux.sandbox import LinuxSandbox


class SandboxHandler:
    def __init__(self, linux_config_folder: Path, os: str):
        """
        Initialize the sandbox handler with the given OS and Linux config folder.

        Args:
            linux_config_folder (Path): The path to the Linux sandbox config folder.
            os (str): The operating system to use.
        """
        self.os = os
        self.linux_sandbox = LinuxSandbox(linux_config_folder)

    def check_folder_exists(self, os: str) -> None:
        """
        Check if the sandbox folder exists for the given OS.

        Args:
            os (str): The operating system to check.
        """
        if os == "Linux":
            self.linux_sandbox.check_folder_exists()
        elif os == "Windows":
            print("Windows sandbox is not yet supported")
            return

    def generate_profile(self, file_name: str, profile: str | None = None) -> None:
        """
        Generate a sandbox profile for the given file.

        Args:
            file_name (str): The name of the file to generate a profile for.
            profile (str | None): The profile to use. If None, the default profile will be used.
        """
        if self.os == "Linux":
            self.check_folder_exists("Linux")
            return self.linux_sandbox.generate_profile(file_name, profile)
        elif self.os == "Windows":
            print("Windows sandbox is not yet supported")
            return

    def run_sandbox(self, file_path: Path) -> int:
        """
        Run the sandbox for the given file.

        Args:
            file_path (Path): The path to the file to run in the sandbox.
        """
        self.check_folder_exists(self.os)
        self.generate_profile(file_path.name)
        if self.os == "Linux":
            return self.linux_sandbox.run_sandbox(file_path=file_path)
        elif self.os == "Windows":
            print("Windows sandbox is not yet supported")
            return -2
        else:
            return -1
