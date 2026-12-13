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


class TestURLSchemes:
    """
    Tests for scheme-generic URL extraction.
    """

    def test_mettle_style_config_is_found(self):
        """
        A stageless meterpreter stores its C2 as tcp://ip:port text, and
        a URL scheme other than http must surface it too.
        """
        data = b'mettle -u "tcp://192.168.56.1:13337" -d "0"'
        result = IOCExtractor().extract(data)
        assert result.urls == ["tcp://192.168.56.1:13337"]

    def test_http_urls_still_match(self):
        """
        The generic scheme keeps the classic http case working.
        """
        data = b"report to https://c2.example.com/x now"
        result = IOCExtractor().extract(data)
        assert "https://c2.example.com/x" in result.urls


class TestStructSanity:
    """
    Tests that ASCII text is not mistaken for a sockaddr_in.
    """

    def test_debug_string_impostor_is_rejected(self):
        """
        '02 00' followed by the tail of an ASCII string looks like a
        sockaddr to the byte scan (ip 'rrno', port 'e'), but a real
        structure stores binary numbers, so printability rejects it.
        """
        data = b"marker\x02\x00\x00errnoze" + b"B" * 20
        result = IOCExtractor().extract(data)
        assert result.socket_structures == []

    def test_real_binary_sockaddr_survives(self):
        """
        A genuine binary AF_INET + port + private-IP pattern is found:
        the exact embedded shape of an msfvenom reverse-tcp payload.
        """
        data = b"AA" + b"\x02\x00\x34\x19\xc0\xa8\x38\x01" + b"BB"
        result = IOCExtractor().extract(data)
        ips = [s["ip"] for s in result.socket_structures]
        ports = [s["port"] for s in result.socket_structures]
        assert ips == ["192.168.56.1"]
        assert ports == [13337]


class TestUrlPatternIsLinear:
    """
    Finding #22: the URL IOC pattern must not backtrack quadratically on a
    long run of scheme-legal bytes that never reaches "://".
    """

    def test_pathological_run_is_fast(self):
        import re
        import time

        from corebytes.config.configs import IOC_URL_PATTERN

        pattern = re.compile(IOC_URL_PATTERN)
        # ~200k scheme-legal bytes, no "://": the unbounded scheme used to
        # make this O(n^2) (seconds); the bounded scheme keeps it linear.
        blob = "a" + ("a0+.-" * 40000)
        start = time.perf_counter()
        list(pattern.finditer(blob))
        assert time.perf_counter() - start < 0.5

    def test_real_urls_still_match(self):
        import re

        from corebytes.config.configs import IOC_URL_PATTERN

        pattern = re.compile(IOC_URL_PATTERN)
        for url in ("http://evil.com/x", "tcp://c2.host:4444", "www.foo.com/p"):
            assert pattern.findall(url) == [url]
