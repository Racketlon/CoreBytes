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
    socket_structures: List[dict]  # New: Found structural connections


class IOCExtractor:
    """
    Extracts IOCs by analyzing binary structures rather than hardcoded lists.
    """

    def __init__(self) -> None:
        pass

    def extract(self, data: bytes) -> IOCResult:
        if not data:
            return IOCResult([], [], [], [], [])

        # Structural Analysis (Finding the sockaddr_in structure)
        socket_info = self._find_socket_structures(data)

        # Heuristic String Extraction
        all_strings = self._extract_printable_strings(data)

        # Pattern Matching on extracted strings
        urls = self._filter_urls(all_strings)
        domains = self._filter_domains(all_strings)

        # Organize results
        ips = list(set([s["ip"] for s in socket_info]))
        ports = list(set([s["port"] for s in socket_info]))

        return IOCResult(
            ips=sorted(ips),
            urls=sorted(urls),
            domains=sorted(domains),
            ports=sorted(ports),
            socket_structures=socket_info,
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
