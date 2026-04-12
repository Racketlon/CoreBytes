"""
OS Detection Module
"""

from pathlib import Path
import magic


class DetectOS:
    def __init__(self) -> None:
        self.os_detect_key = {
            "Windows": ["PE32+", "MS", "Windows"],
            "Linux": ["ELF", "LSB"],
            "MacOS": ["Mach-O"],
        }

    def get_os_by_file(self, file_path: Path, ai: bool = False):
        try:
            # Detect file type
            detected = magic.from_file(file_path)

            # Iterate through the dictionary to find a match
            for os_name, keywords in self.os_detect_key.items():
                # Check if any keyword for this OS exists in the file description
                if any(key.lower() in detected.lower() for key in keywords):
                    return [os_name, None] if not ai else [os_name, detected]

            return ["Unknown", None]

        except Exception as e:
            print(f"Error reading file: {e}")
            return [None, None]
