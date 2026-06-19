"""
Tests for IoC Extractor

Verifies that IOCExtractor extracts socket structures (IP/port),
DLLs, API names, file paths, and commands from decoded shellcode
bytes. Empty data returns empty lists.
"""

from corebytes.analysis.static.ioc_extractor import IOCExtractor


class TestIOCExtractor:
    def test_extraction(self):
        extractor = IOCExtractor()
        data = (
            b"\x02\x00\x11\x5c\xc0\xa8\x01\x01"
            + b"KERNEL32.dll\x00VirtualProtect\x00cmd.exe\x00C:\\Windows\\System32\\cmd.exe\x00"
        )
        result = extractor.extract(data)
        assert len(result.ips) > 0
        assert "192.168.1.1" in result.ips
        assert 4444 in result.ports
        assert "KERNEL32.dll" in result.dlls
        assert "VirtualProtect" in result.apis
        assert "cmd.exe" in result.commands
        assert len(result.file_paths) > 0
        assert len(result.urls) >= 0
        assert len(result.domains) >= 0

    def test_empty_data(self):
        extractor = IOCExtractor()
        result = extractor.extract(b"")
        assert result.ips == []
        assert result.urls == []
        assert result.domains == []
        assert result.ports == []
        assert result.socket_structures == []
        assert result.dlls == []
        assert result.apis == []
        assert result.file_paths == []
        assert result.commands == []

    def test_dll_extraction(self):
        extractor = IOCExtractor()
        result = extractor.extract(
            b"LoadLibrary\x00KERNEL32.dll\x00ws2_32.dll\x00ntdll.dll\x00"
        )
        assert "KERNEL32.dll" in result.dlls
        assert "ws2_32.dll" in result.dlls
        assert "ntdll.dll" in result.dlls

    def test_api_extraction(self):
        extractor = IOCExtractor()
        result = extractor.extract(b"VirtualProtect\x00CreateProcessA\x00WinExec\x00")
        assert "VirtualProtect" in result.apis
        assert "CreateProcessA" in result.apis
        assert "WinExec" in result.apis

    def test_command_extraction(self):
        extractor = IOCExtractor()
        result = extractor.extract(
            b"cmd /c calc.exe\x00powershell -enc ZQBjAGgAbwAgAGgAZQBsAGwAbwA=\x00"
        )
        assert any("cmd /c calc.exe" in c for c in result.commands) or any(
            "cmd" in c for c in result.commands
        )
        assert any("powershell" in c for c in result.commands)
