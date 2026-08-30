"""
OS Detection Module

Identifies the target operating system of a binary file by reading
its file-type magic signature.  Supports Windows PE, Linux ELF, and
macOS Mach-O formats.

The Engine uses this to select the correct analyzer (PEFileAnalyzer
vs ELFAnalyzer) for static analysis.
"""

from pathlib import Path

import magic


class DetectOS:
    """
    File-to-OS matcher using libmagic signatures.

    Each supported OS has a set of keywords that are searched in
    the magic description string.  The first matching OS wins.
    """

    def __init__(self) -> None:
        """Initialise the OS keyword dictionary."""
        self.os_detect_key = {
            "Windows": ["PE32+", "MS", "Windows"],
            "Linux": ["ELF", "LSB"],
            "MacOS": ["Mach-O"],
        }

    def get_os_by_file(self, file_path: Path, ai: bool = False) -> list:
        """
        Detect the target OS from a file's magic signature.

        Args:
            file_path (Path): Path to the file to inspect.
            ai (bool): If True, also returns the raw magic description.

        Returns:
            [os_name, None] or [os_name, magic_description] if ai=True.
            Returns ["Unknown", None] if no OS matched.
            Returns [None, None] on error (missing file, permissions).
        """
        try:
            detected = magic.from_file(file_path)

            for os_name, keywords in self.os_detect_key.items():
                if any(key.lower() in detected.lower() for key in keywords):
                    return [os_name, None] if not ai else [os_name, detected]

            return ["Unknown", None]

        except Exception as e:
            print(f"Error reading file: {e}")
            return [None, None]
