"""
OS Detection Module

Identifies the target operating system of a binary file from its file
header.  Supports Windows PE, Linux ELF, macOS Mach-O, and shell scripts.

The Engine uses this to select the correct analyzer (PEFileAnalyzer
vs ELFAnalyzer) for static analysis.
"""

from pathlib import Path

from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine


class DetectOS:
    """
    File-to-OS matcher using file header signatures.

    Each supported OS has a set of keywords that are searched in a
    readable description string derived from the file header.  The
    first matching OS wins.

    """

    def __init__(self) -> None:
        """
        Initialise the OS keyword dictionary and load the native engine.
        """
        self.os_detect_key = {
            "Windows": ["PE32+", "MS", "Windows", "MZ"],
            "Linux": ["ELF", "LSB", "shell", "Shebang"],
            "MacOS": ["Mach-O"],
        }
        # The magic-byte description is computed by the native engine when it is
        # available; otherwise the pure-Python reference below runs. A missing or
        # schema-mismatched engine fails closed to None (CLAUDE.md invariant 8),
        # so detection still works without the Rust build.
        try:
            self._engine = load_engine()
        except RustEngineUnavailable:
            self._engine = None

    @staticmethod
    def _detect_format_python(data: bytes) -> str:
        """
        Describe a file header from its magic bytes (pure-Python reference).

        This is the parity reference and the fallback for
        ``corebytes_engine.detect_os_format``; it is byte-only and must keep
        returning exactly what the Rust port returns on the parity corpus. Do
        not change it to call the engine. The shell-script-by-suffix case is
        intentionally *not* here - it depends on the filename and is applied by
        :meth:`_header_description`.

        Args:
            data (bytes): The leading bytes of the file.

        Returns:
            str: An ELF/PE/Mach-O/shell-script label, or ``"Unknown binary"``.
        """
        if data.startswith(b"\x7fELF"):
            bitness = "64-bit" if data[4:5] == b"\x02" else "32-bit"
            return f"ELF {bitness} Linux executable"
        if data.startswith(b"MZ"):
            return "Windows PE executable"
        if data.startswith(b"\xcf\xfa\xed\xfe") or data.startswith(b"\xce\xfa\xed\xfe"):
            return "Mach-O executable"
        if data.startswith(b"#!"):
            return "Linux shell script"
        return "Unknown binary"

    def _header_description(self, file_path: Path) -> str:
        """
        Return a diagnostic description from the file's magic bytes.

        Dispatches the byte-only detection to the native engine when present,
        falling back to :meth:`_detect_format_python`, then applies the
        filename-based shell-script fallback that the engine deliberately does
        not do.

        Args:
            file_path (Path): Path to the file to inspect.

        Returns:
            str: The header description, with ``.sh``/``.bash`` files that match
            nothing else reported as a shell script.
        """
        data = file_path.read_bytes()[:16]
        if self._engine is not None:
            description = self._engine.detect_os_format(bytes(data))
        else:
            description = self._detect_format_python(data)
        # Filename fallback: an unrecognised .sh/.bash file is a shell script.
        # This stays in Python because the engine never sees the filename.
        if description == "Unknown binary" and file_path.suffix in (".sh", ".bash"):
            return "Linux shell script"
        return description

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
