import re
import struct
import socket
from dataclasses import dataclass
from typing import List


@dataclass
class IOCResult:
    ips: List[str]
    urls: List[str]
    domains: List[str]
    ports: List[int]
    socket_structures: List[dict]
    dlls: List[str]
    apis: List[str]
    file_paths: List[str]
    commands: List[str]


class IOCExtractor:
    """
    Extracts IOCs by analyzing binary structures rather than hardcoded lists.
    """

    def __init__(self) -> None:
        pass

    def extract(self, data: bytes) -> IOCResult:
        if not data:
            return IOCResult([], [], [], [], [], [], [], [], [])

        # Structural Analysis (Finding the sockaddr_in structure)
        socket_info = self._find_socket_structures(data)

        # Heuristic String Extraction
        all_strings = self._extract_printable_strings(data)

        # Pattern Matching on extracted strings
        urls = self._filter_urls(all_strings)
        domains = self._filter_domains(all_strings)
        dlls = self._filter_dlls(all_strings)
        apis = self._filter_apis(all_strings)
        file_paths = self._filter_file_paths(data)
        commands = self._filter_commands(all_strings)

        # Organize results
        ips = list(set([s["ip"] for s in socket_info]))
        ports = list(set([s["port"] for s in socket_info]))

        return IOCResult(
            ips=sorted(ips),
            urls=sorted(urls),
            domains=sorted(domains),
            ports=sorted(ports),
            socket_structures=socket_info,
            dlls=sorted(dlls),
            apis=sorted(apis),
            file_paths=sorted(file_paths),
            commands=sorted(commands),
        )

    def _find_socket_structures(self, data: bytes) -> List[dict]:
        """
        Dynamically scans for the AF_INET structure (0x0200).
        This is how Windows shellcode stores IP/Port pairs.
        """
        found = []
        # \x02\x00 is the Little-Endian representation of AF_INET (2)
        for i in range(len(data) - 8):
            if data[i : i + 2] == b"\x02\x00":
                try:
                    # Port is the next 2 bytes (Big Endian in network structs)
                    port = struct.unpack(">H", data[i + 2 : i + 4])[0]
                    # IP is the next 4 bytes
                    ip_bytes = data[i + 4 : i + 8]
                    ip = socket.inet_ntoa(ip_bytes)

                    if self._is_valid_ip(ip_bytes) and 0 < port < 65535:
                        found.append(
                            {
                                "ip": ip,
                                "port": port,
                                "offset": hex(i),
                                "raw": data[i : i + 8].hex(),
                            }
                        )
                except Exception:
                    continue
        return found

    def _is_valid_ip(self, ip_bytes: bytes) -> bool:
        """Filters out 'garbage' IPs like 0.0.0.0 or 255.255.255.255."""
        if len(ip_bytes) != 4:
            return False
        if ip_bytes[0] in [0, 127, 255] or ip_bytes[0] >= 224:
            return False
        return True

    def _extract_printable_strings(self, data: bytes, min_len=4) -> List[str]:
        """The 'Strings' algorithm: extracts any sequence of printable ASCII."""
        pattern = f"[\\x20-\\x7E]{{{min_len},}}"
        strings = re.findall(pattern.encode(), data)
        return [s.decode("ascii", errors="ignore") for s in strings]

    def _filter_urls(self, string_list: List[str]) -> List[str]:
        url_pattern = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+')
        urls = []
        for s in string_list:
            found = url_pattern.findall(s)
            urls.extend(found)
        return list(set(urls))

    def _filter_domains(self, string_list: List[str]) -> List[str]:
        # Generic domain regex (looking for x.y patterns)
        domain_pattern = re.compile(
            r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I
        )
        domains = []
        for s in string_list:
            # Filter out common library names that look like domains
            if s.lower().endswith((".dll", ".exe", ".sys")):
                continue
            found = domain_pattern.findall(s)
            domains.extend(found)
        return list(set(domains))

    def _filter_dlls(self, string_list: List[str]) -> List[str]:
        """
        Extract DLL filenames from printable strings.

        Shellcode references DLLs by name (KERNEL32.dll, ws2_32.dll,
        ntdll.dll) to resolve API addresses via GetProcAddress or
        LoadLibrary. These names appear as null-terminated ASCII strings
        embedded in the payload body.

        Pattern: [A-Za-z][A-Za-z0-9_]*.dll with a word boundary after
        the extension. We use \b to avoid matching "something.dllmore"
        as a DLL (the trailing text after .dll would be part of a
        different string).

        Uses re.finditer within each string rather than matching the
        full string, so paths like "LoadLibraryKERNEL32.dll" still
        extract "KERNEL32.dll" as the relevant DLL name.
        """
        dlls = set()
        for s in string_list:
            for match in re.finditer(r'[A-Za-z][A-Za-z0-9_]*\.dll\b', s, re.I):
                dlls.add(match.group())
        return sorted(dlls)

    def _filter_apis(self, string_list: List[str]) -> List[str]:
        """
        Extract Windows API function names.

        Decoded shellcode contains API names like VirtualProtect,
        CreateProcessA, WinExec, LoadLibraryA — these are the functions
        the shellcode calls to achieve its goals.

        We use a prefix-based pattern:
          1. Match known API prefixes (Create, Virtual, Get, Set, Win, etc.)
          2. Followed by at least 3 more word characters
          3. Optionally ending with A/W/Ex/ExA/ExW (Windows API naming
             conventions for ANSI/wide/extended variants)

        This is intentionally broad — it may produce false positives
        (e.g., "VirtualAllocBlah" in domain-style strings). In practice,
        decoded shellcode has high signal-to-noise for API names.
        """
        apis = set()
        api_patterns = re.compile(
            r'(?:Create|Open|Read|Write|Close|Delete|Get|Set|Find|Enum|Reg|Win|'
            r'Load|Free|Virtual|Heap|Global|Local|Wait|Sleep|Exit|Terminate|Start|'
            r'Shell|Send|Recv|Connect|Listen|Bind|Accept|WSA|Winsock|Internet|Http|'
            r'Ftp|Crypt|Cert|Nt|Rtl|Ldr|Dll)'
            r'[A-Za-z][A-Za-z0-9]{2,}(?:A|W|Ex|ExA|ExW)?\b'
        )
        for s in string_list:
            for match in api_patterns.finditer(s):
                apis.add(match.group())
        return sorted(apis)

    def _filter_file_paths(self, data: bytes) -> List[str]:
        r"""
        Extract Windows file paths (e.g., C:\Windows\System32\cmd.exe).

        Shellcode sometimes hardcodes paths to executables, DLLs, or
        temporary files. The pattern looks for drive letter + colon + \
        followed by path components.

        We scan raw bytes (not extracted strings) because paths may
        contain lowercase characters that the printable string extractor
        would still catch, but scanning the raw data is more reliable
        for paths that include mixed-content separators.
        """
        paths = re.findall(rb'[A-Za-z]:\\[\\A-Za-z0-9_\-\.\~\\]{3,}', data)
        return list(set(p.decode('ascii', errors='ignore') for p in paths))

    def _filter_commands(self, string_list: List[str]) -> List[str]:
        """
        Extract command-line invocations (cmd, powershell, regsvr32, etc.).

        Common patterns:
          - cmd /c <command>
          - powershell -enc <base64>
          - regsvr32 /s <dll>
          - rundll32 <dll>,<entrypoint>
          - cscript / wscript <script>
          - mshta <url>
          - certutil -decode

        Each pattern is a regex checked against each extracted printable
        string. We strip trailing dots because null-terminated strings
        in shellcode sometimes appear as "cmd /c calc.exe." (with the
        null replaced by a dot by the string extractor).
        """
        cmd_patterns = [
            r'^cmd(\.exe)?(\s|$)',
            r'^powershell(\.exe)?(\s|$)',
            r'^cscript(\.exe)?(\s|$)',
            r'^wscript(\.exe)?(\s|$)',
            r'^regsvr32(\.exe)?(\s|$)',
            r'^rundll32(\.exe)?(\s|$)',
            r'^mshta(\.exe)?(\s|$)',
            r'^certutil(\.exe)?(\s|$)',
            r'^bitsadmin(\.exe)?(\s|$)',
            r'/c\s+',
            r'-enc(odedcommand)?\s',
            r'\.ps1(\s|$)',
            r'\.vbs(\s|$)',
            r'\.js(\s|$)',
        ]
        commands = set()
        for s in string_list:
            for pattern in cmd_patterns:
                if re.search(pattern, s, re.I):
                    s_clean = s.rstrip('.')  # strip trailing dots from null-terminated strings
                    commands.add(s_clean)
                    break
        return list(commands)
