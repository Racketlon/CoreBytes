"""
OS Detection Module

Identifies the target operating system of a binary file from its file
header.  Supports Windows PE, Linux ELF, macOS Mach-O, and shell scripts.

The Engine uses this to select the correct analyzer (PEFileAnalyzer
vs ELFAnalyzer) for static analysis.
"""

from pathlib import Path


class DetectOS:
    """
    File-to-OS matcher using file header signatures.

    Each supported OS has a set of keywords that are searched in a
    readable description string derived from the file header.  The
    first matching OS wins.

    """

    def __init__(self) -> None:
        """
        Initialise the OS keyword dictionary.
        """
        self.os_detect_key = {
            "Windows": ["PE32+", "MS", "Windows", "MZ"],
            "Linux": ["ELF", "LSB", "shell", "Shebang"],
            "MacOS": ["Mach-O"],
        }

    @staticmethod
    def _header_description(file_path: Path) -> str:
        """
        Return a diagnostic description from the file's magic bytes.
        """
        data = file_path.read_bytes()[:16]
        if data.startswith(b"\x7fELF"):
            bitness = "64-bit" if data[4:5] == b"\x02" else "32-bit"
            return f"ELF {bitness} Linux executable"
        if data.startswith(b"MZ"):
            return "Windows PE executable"
        if data.startswith(b"\xcf\xfa\xed\xfe") or data.startswith(b"\xce\xfa\xed\xfe"):
            return "Mach-O executable"
        if data.startswith(b"#!") or file_path.suffix in (".sh", ".bash"):
            return "Linux shell script"
        return "Unknown binary"

    def get_os_by_file(self, file_path: Path, ai: bool = False) -> list:
        """
        Detect the target OS from a file's header.

        Args:
            file_path (Path): Path to the file to inspect.
            ai (bool): If True, also returns the description string.

        Returns:
            [os_name, None] or [os_name, magic_description] if ai=True.
            Returns ["Unknown", None] if no OS matched.
            Returns [None, None] on error (missing file, permissions).

        """
        file_path = Path(file_path).resolve()
        try:
            detected = self._header_description(file_path)
            for os_name, keywords in self.os_detect_key.items():
                if any(key.lower() in detected.lower() for key in keywords):
                    return [os_name, None] if not ai else [os_name, detected]

            return ["Unknown", None]

        except Exception as exc:
            # An unreadable file is simply "unknown" here.
            print(f"Error reading file: {exc}")
            return [None, None]
