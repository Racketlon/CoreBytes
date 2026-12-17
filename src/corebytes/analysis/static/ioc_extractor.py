"""
IoC Extractor Module

Extracts Indicators of Compromise (IOCs) from decoded shellcode bytes.

IOCs are artifacts observed in decoded payload data that reveal the
malware's capabilities and targets. We extract two categories:
  - Structural: socket structures (sockaddr_in) found by scanning for
    AF_INET markers (0x0200) in raw bytes. This reveals C2 server
    IP/port pairs.
  - Heuristic: Printable ASCII strings extracted via the "strings"
    algorithm, then filtered against regex patterns for URLs, domains,
    DLLs, API/syscall names (Windows + Linux), file paths (Windows +
    Linux), and command invocations.

The Engine receives an IOCResult and passes it to the AI
module for threat assessment reporting.
"""

import re
import socket
import struct
from dataclasses import dataclass

from corebytes.analysis.rust_engine import (
    RustEngineUnavailable,
    load_engine,
    run_with_engine_fallback,
)
from corebytes.config.configs import (
    IOC_API_PREFIX_PATTERN_LINUX,
    IOC_API_PREFIX_PATTERN_WINDOWS,
    IOC_CMD_PATTERNS_LINUX,
    IOC_CMD_PATTERNS_WINDOWS,
    IOC_DLL_PATTERN,
    IOC_DOMAIN_PATTERN,
    IOC_EXCLUDED_DOMAINS,
    IOC_FILE_PATH_PATTERN_LINUX,
    IOC_FILE_PATH_PATTERN_WINDOWS,
    IOC_MIN_STRING_LENGTH,
    IOC_URL_PATTERN,
)


@dataclass
class IOCResult:
    """
    Container for all extracted Indicators of Compromise.

    Attributes:
        ips: List of IPv4 addresses (C2 servers) found in socket structures
        urls: List of HTTP/HTTPS URLs from printable strings
        domains: List of domain names from printable strings
        ports: List of TCP/UDP ports from socket structures
        socket_structures: Raw sockaddr_in entries with offset and hex dump
        dlls: DLL filenames referenced by shellcode (e.g., "kernel32.dll")
        apis: API or syscall function names from both platforms
              (e.g., "VirtualProtect", "execve", "geteuid")
        file_paths: File paths from both platforms
                    (e.g., "C:\\Windows\\...", "/bin/sh")
        commands: Command-line invocations (e.g., "cmd /c calc.exe", "/bin/sh -c ...")

    """

    ips: list[str]
    urls: list[str]
    domains: list[str]
    ports: list[int]
    socket_structures: list[dict]
    dlls: list[str]
    apis: list[str]
    file_paths: list[str]
    commands: list[str]


class IOCExtractor:
    """
    Extracts IOCs by analyzing binary structures and printable strings.

    The extraction pipeline:
      1. Scan raw bytes for sockaddr_in structures (AF_INET = 0x0200)
         to find C2 IP/port pairs embedded in the payload.
      2. Extract all printable ASCII sequences (the "strings" algorithm).
      3. Filter strings against regex patterns for each IOC type.

    Patterns are loaded from configs.py so tuning detection thresholds
    does not require modifying extraction logic.

    """

    def __init__(self) -> None:
        """
        Initialize the IOC extractor with precompiled regex patterns.

        """
        self._api_pattern_windows = re.compile(IOC_API_PREFIX_PATTERN_WINDOWS)
        self._api_pattern_linux = re.compile(IOC_API_PREFIX_PATTERN_LINUX)
        self._url_pattern = re.compile(IOC_URL_PATTERN)
        self._domain_pattern = re.compile(IOC_DOMAIN_PATTERN, re.IGNORECASE)
        self._dll_pattern = re.compile(IOC_DLL_PATTERN, re.IGNORECASE)
        self._file_path_pattern_windows = IOC_FILE_PATH_PATTERN_WINDOWS
        self._file_path_pattern_linux = IOC_FILE_PATH_PATTERN_LINUX
        self._cmd_patterns = [
            re.compile(p, re.IGNORECASE)
            for p in IOC_CMD_PATTERNS_WINDOWS + IOC_CMD_PATTERNS_LINUX
        ]
        # Native scanner: the same patterns compiled once in the engine. The
        # config owns the patterns (invariant 7); they are passed in, never
        # duplicated in Rust. A missing/mismatched engine, or a pattern the
        # engine's regex dialect rejects, falls back to the pure-Python path
        # (fail closed, CLAUDE.md invariant 8). The byte patterns are decoded to
        # str because the engine takes its regex sources as text.
        try:
            self._scanner = load_engine().IocScanner(
                IOC_URL_PATTERN,
                IOC_DOMAIN_PATTERN,
                IOC_DLL_PATTERN,
                IOC_API_PREFIX_PATTERN_WINDOWS,
                IOC_API_PREFIX_PATTERN_LINUX,
                IOC_FILE_PATH_PATTERN_WINDOWS.decode("ascii"),
                IOC_FILE_PATH_PATTERN_LINUX.decode("ascii"),
                list(IOC_CMD_PATTERNS_WINDOWS) + list(IOC_CMD_PATTERNS_LINUX),
                list(IOC_EXCLUDED_DOMAINS),
                IOC_MIN_STRING_LENGTH,
            )
        except (RustEngineUnavailable, ValueError):
            # RustEngineUnavailable: engine missing or schema mismatch.
            # ValueError: a pattern the engine's regex dialect rejected.
            self._scanner = None

    def _is_valid_ip(self, ip_bytes: bytes) -> bool:
        """
        Filter out invalid/uninteresting IP addresses.

        We exclude:
          - 0.0.0.0 (uninitialised)
          - 127.x.x.x (loopback)
          - 255.x.x.x (broadcast)
          - 224.x.x.x+ (multicast)
          - 0x40-0x4f (x86-64 REX prefixes) — these appear constantly in
            x86-64 machine code as instruction prefixes, not real IPs.
          - 0x0f (x86 two-byte opcode prefix) — extremely common in code.

        These addresses are never used as C2 servers in practice.

        """
        if len(ip_bytes) != 4:
            return False
        if ip_bytes[0] in [0, 127, 255] or ip_bytes[0] >= 224:
            return False
        # Filter out IPs that look like x86-64 REX prefixes or common
        # opcode prefixes — these are machine-code artifacts, not IPs.
        if 0x40 <= ip_bytes[0] <= 0x4F:
            return False
        if ip_bytes[0] == 0x0F:
            return False
        return True

    def _is_ascii_impostor(self, ip_bytes: bytes, port: int) -> bool:
        """
        Recognise candidates that are plain ASCII text, not a structure.

        Debug and symbol sections contain string tables; a string can
        start with the bytes 02 00 and continue as "errno flick" - the
        AF_INET shape inside pure text. A real sockaddr stores the
        address as binary numbers, so all four IP bytes printable plus an
        ASCII-range port whose high byte is 0 is text noise, never a
        structure. This kills the debug-string impostors that survive
        below the false-positive threshold.

        """
        if not all(0x20 <= b <= 0x7E for b in ip_bytes):
            return False
        return 0 < port < 128

    def _extract_printable_strings(
        self, data: bytes, min_len: int = IOC_MIN_STRING_LENGTH
    ) -> list[str]:
        """
        Extract sequences of printable ASCII characters from raw bytes.

        Uses the same algorithm as the Unix 'strings' command: sequences
        of bytes in the printable range (0x20-0x7E) of minimum length.
        Null-terminated strings in shellcode appear as separate entries.

        Args:
            data (bytes): Raw bytes to scan
            min_len (int): Minimum string length (default: IOC_MIN_STRING_LENGTH)

        Returns:
            List of extracted printable strings

        """
        # Regex finds consecutive printable byte sequences (like `strings`
        # command).  A manual loop over ord() would need state tracking to
        # group contiguous printable runs, the regex engine handles that
        # natively via the repeated character class {min_len,}.
        # 0x20 (' ') to 0x7E ('~') is the printable ASCII range.
        pattern = f"[\\x20-\\x7E]{{{min_len},}}"
        strings = re.findall(pattern.encode(), data)
        return [s.decode("ascii", errors="ignore") for s in strings]

    def _find_socket_structures(self, data: bytes) -> list[dict]:
        """
        Scan for AF_INET (0x0200) sockaddr_in structures in raw bytes.

        Windows shellcode uses sockaddr_in to store IP/port pairs for
        connect/recv/send calls. The structure is:
          - 2 bytes: AF_INET (0x0200 in little-endian)
          - 2 bytes: Port (big-endian, network byte order)
          - 4 bytes: IPv4 address

        Shellcode often builds the structure with two consecutive push
        imm32 instructions — IP first, then AF_INET+port. The fields
        are contiguous on the stack but not in the opcode bytes, so we
        check both directions: IP after AF_INET (forward) and IP before
        AF_INET (backward, for the two-push pattern).

        Returns:
            List of dicts with ip, port, offset, and raw hex dump

        """
        found = []
        # \x02\x00 is AF_INET (2) in little-endian marks a sockaddr_in.
        # Forward scan reads up to i+8 (IP bytes); backward reads up to
        # i+3 (raw field: data[i-6:i+3]).  The backward pattern needs
        # i to reach the AF_INET deep inside a push instruction, which
        # can be at i = len-4.  Use len-3 so i maxes at len-4; the
        # forward branch catches OOB reads via its try/except.
        for i in range(max(0, len(data) - 3)):
            if data[i : i + 2] != b"\x02\x00":
                continue

            # Forward: port+IP immediately after AF_INET
            try:
                port = struct.unpack(">H", data[i + 2 : i + 4])[0]
                ip_bytes = data[i + 4 : i + 8]
                ip = socket.inet_ntoa(ip_bytes)
                if (
                    self._is_valid_ip(ip_bytes)
                    and 0 < port < 65535
                    and not self._is_ascii_impostor(ip_bytes, port)
                ):
                    found.append(
                        {
                            "ip": ip,
                            "port": port,
                            "offset": hex(i),
                            "raw": data[i : i + 8].hex(),
                        }
                    )
            except Exception:
                pass

            # Backward: IP before AF_INET (two-push pattern)
            # Shellcode often uses back-to-back push imm32 instructions:
            #   68 II II II II   push <IP little-endian>   (5 bytes)
            #   68 02 00 PP PP   push <AF_INET+port>       (5 bytes)
            # AF_INET (\x02\x00) starts at the second byte of the second
            # push's immediate (the opcode is at i-1).  The IP is the
            # 4-byte immediate of the first push (opcode at i-6), stored
            # at i-5 through i-2.
            if i < 6:
                continue
            if data[i - 1] != 0x68:
                continue
            try:
                port = struct.unpack(">H", data[i + 2 : i + 4])[0]
                ip_bytes = data[i - 5 : i - 1]
                ip = socket.inet_ntoa(ip_bytes)
                if (
                    self._is_valid_ip(ip_bytes)
                    and 0 < port < 65535
                    and not self._is_ascii_impostor(ip_bytes, port)
                ):
                    found.append(
                        {
                            "ip": ip,
                            "port": port,
                            "offset": hex(i - 6),
                            "raw": data[i - 6 : i + 3].hex(),
                        }
                    )
            except Exception:
                continue
        return found

    def _filter_urls(self, string_list: list[str]) -> list[str]:
        """
        Filter URLs (https?:// and www.) from printable strings.
        """
        urls = set()
        for s in string_list:
            for match in self._url_pattern.finditer(s):
                urls.add(match.group())
        return sorted(urls)

    def _filter_domains(self, string_list: list[str]) -> list[str]:
        """
        Filter domain names from printable strings.

        Excludes .dll/.exe/.sys suffixes so "kernel32.dll" is not
        flagged as a domain.

        """
        domains = set()
        for s in string_list:
            if s.lower().endswith(IOC_EXCLUDED_DOMAINS):
                continue
            for match in self._domain_pattern.finditer(s):
                domains.add(match.group())
        return sorted(domains)

    def _filter_dlls(self, string_list: list[str]) -> list[str]:
        """
        Filter DLL filenames from printable strings.

        Uses re.finditer within each string to extract DLL names even
        when concatenated with other text.

        """
        dlls = set()
        for s in string_list:
            for match in self._dll_pattern.finditer(s):
                dlls.add(match.group())
        return sorted(dlls)

    def _filter_apis(self, string_list: list[str]) -> list[str]:
        """
        Filter API / syscall function names from printable strings.

        Matches both Windows (PascalCase) and Linux (lowercase) patterns.

        """
        apis = set()
        for s in string_list:
            for match in self._api_pattern_windows.finditer(s):
                apis.add(match.group())
            for match in self._api_pattern_linux.finditer(s):
                apis.add(match.group())
        return sorted(apis)

    def _filter_file_paths(self, data: bytes) -> list[str]:
        """
        Filter file paths from raw bytes.

        Matches both Windows (drive-letter absolute) and Linux (/) path patterns.
        Scans raw bytes (not extracted strings) because path separators
        may appear differently in the printable string output.

        """
        paths = set()
        for match in re.finditer(self._file_path_pattern_windows, data):
            paths.add(match.group().decode("ascii", errors="ignore"))
        for match in re.finditer(self._file_path_pattern_linux, data):
            paths.add(match.group().decode("ascii", errors="ignore"))
        return sorted(paths)

    def _filter_commands(self, string_list: list[str]) -> list[str]:
        """
        Filter command-line invocations from printable strings.

        Matches both Windows (cmd, powershell, regsvr32, etc.) and Linux
        (/bin/sh, python, wget, curl, etc.) patterns.
        Strips trailing dots from null-terminated shellcode strings.

        """
        commands = set()
        for s in string_list:
            for pattern in self._cmd_patterns:
                if pattern.search(s):
                    s_clean = s.rstrip(".")
                    commands.add(s_clean)
                    break
        return sorted(commands)

    def extract(self, data: bytes, structural: bool = True) -> IOCResult:
        """
        Run all IOC extraction on decoded shellcode data.

        Dispatches to the native engine when it is available, falling back to
        the pure-Python :meth:`_extract_python` otherwise (fail closed). The two
        return the same ``IOCResult`` on the parity corpus; the Python path is
        the reference and never routes through the engine.

        Args:
            data (bytes): Decoded shellcode bytes (output of a decoder)
            structural (bool): If True, scan for socket structures (IP/port pairs).
                        Set to False for raw section bytes to avoid false
                        positives from x86 machine code matching AF_INET.

        Returns:
            IOCResult with all found indicators, empty lists for none

        """
        # Empty input does no work; short-circuit before the engine so the
        # degenerate case never pays the FFI/dict-build cost (keeps the Rust
        # path from ever being slower than Python - CLAUDE.md §3.2 migration
        # rule). Both paths return the same all-empty result for empty input.
        if not data:
            return IOCResult([], [], [], [], [], [], [], [], [])

        def _engine() -> IOCResult:
            raw = self._scanner.extract(bytes(data), structural)
            return IOCResult(
                ips=raw["ips"],
                urls=raw["urls"],
                domains=raw["domains"],
                ports=raw["ports"],
                socket_structures=raw["socket_structures"],
                dlls=raw["dlls"],
                apis=raw["apis"],
                file_paths=raw["file_paths"],
                commands=raw["commands"],
            )

        if self._scanner is not None:
            # On any engine error, fall back to the Python reference so IoC
            # extraction still runs (CLAUDE.md invariant 9).
            return run_with_engine_fallback(
                _engine,
                lambda: self._extract_python(data, structural),
                context="ioc_extract",
            )
        return self._extract_python(data, structural)

    def _extract_python(self, data: bytes, structural: bool = True) -> IOCResult:
        """
        Pure-Python IOC extraction - the parity reference and the fallback.

        This is what the native engine is checked against on the parity corpus;
        it must keep returning exactly what the Rust port returns. Do not change
        it to call the engine.

        Args:
            data (bytes): Decoded shellcode bytes (output of a decoder)
            structural (bool): If True, scan for socket structures (IP/port pairs).

        Returns:
            IOCResult with all found indicators, empty lists for none

        """
        if not data:
            return IOCResult([], [], [], [], [], [], [], [], [])

        socket_info = self._find_socket_structures(data) if structural else []
        all_strings = self._extract_printable_strings(data)

        urls = self._filter_urls(all_strings)
        domains = self._filter_domains(all_strings)
        dlls = self._filter_dlls(all_strings)
        apis = self._filter_apis(all_strings)
        file_paths = self._filter_file_paths(data)
        commands = self._filter_commands(all_strings)

        ips = sorted(set(s["ip"] for s in socket_info))
        ports = sorted(set(s["port"] for s in socket_info))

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

    def extract_best(self, versions: dict[str, bytes | None]) -> IOCResult:
        """
        Try all decoded versions and return the one with the most IOCs.

        Each decoder may produce different output (math strips XOR,
        format decodes Base64, unicorn emulates the stub). We extract
        IOCs from every version and return the richest result.

        Args:
            versions (Dict[str, Optional[bytes]]): Dict mapping decoder name -> decoded bytes or None

        Returns:
            IOCResult with the most indicators found

        """
        best: IOCResult | None = None
        best_count = -1

        for data in versions.values():
            if data is None:
                continue
            result = self.extract(data)
            count = (
                len(result.ips)
                + len(result.urls)
                + len(result.domains)
                + len(result.ports)
                + len(result.dlls)
                + len(result.apis)
                + len(result.file_paths)
                + len(result.commands)
            )
            if count > best_count:
                best = result
                best_count = count

        return (
            best if best is not None else IOCResult([], [], [], [], [], [], [], [], [])
        )
