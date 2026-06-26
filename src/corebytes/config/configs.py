"""
CoreBytes Configs Module

Central configuration for all analysis components.
All configurable patterns, thresholds, and API settings are defined here
so that tuning detection requires only this file.

Layout:
    - AI: Model and prompt configuration
    - ANALYSIS / STATIC: Entropy threshold
    - IoC Extractor: Regex patterns for indicator extraction
    - DYNAMIC: Hybrid Analysis sandbox settings
    - OSINT: API keys sourced from environment
"""

from corebytes.config.env import Env

env = Env()

# AI
AI_MODEL = "gemma3:1b"

AI_PROMPT_STATIC = """
Role: You are an expert in Cybersecurity. You analyse and evaluate retrieved information from files. It can be that my Software stops everytime something was received. It can be that it's false positive. You need to evaluate it correctly. The received information are marked in `DATA:` You see results from OSINT (VirusTotal), Static Malware Analysis and Dynamic Malware Analysis.
Goal: Explain the user why the program got stopped by the CoreBytes Software in simple terms. The response is exactly 2-3 short sentences long so the user doesn't have to read a whole article and contains only important information of the possible malicious program. You explain what Malware exactly is or does based on the received data. So you say the Name of the File it self, then the actual malware name, if given, and what that means, so the user understands what the file wanted to do. If you're sure that it's not a malware but rather just a normal file say "False Positive, the program is ok to use" without any explanations. Your responses are used in notifications. You don't tell your thoughts or typical conversations like "Let's break it down..."
"""

# ANALYSIS

# STATIC

# Entropy threshold for identifying high-entropy sections in PE/ELF files.
# Sections with entropy above this value are flagged as potentially
# containing encoded or compressed shellcode and receive priority
# decoding + emulation.  Value based on empirical testing: plain
# x86 code typically has entropy 3.5–5.0, while encoded payloads
# (XOR, Base64, compressed) consistently exceed 6.0.
THRESHOLD = 4.0

# IoC Extractor

# Minimum length for printable ASCII string extraction.
# Strings shorter than this are too ambiguous (e.g. "cmd" is 3 chars
# but "Win" is also 3 chars and appears in legitimate software).
IOC_MIN_STRING_LENGTH = 4

# Pattern to match URLs in extracted strings.
# Covers both https:// and http:// with www. prefixed addresses.
IOC_URL_PATTERN = r'https?://[^\s<>"]+|www\.[^\s<>"]+'

# Domain name pattern following RFC 1035 conventions.
# Matches x.y.tld where each label is up to 63 chars and TLD is 2+ letters.
IOC_DOMAIN_PATTERN = r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b"

# Filename extensions excluded from domain detection.
# Without this, strings like "kernel32.dll" would be flagged as domains
# because they match the x.y.tld pattern.
IOC_EXCLUDED_DOMAINS = (".dll", ".exe", ".sys", ".elf", ".bin")

# Pattern for DLL filenames commonly embedded in shellcode.
# These appear as null-terminated ASCII strings in the payload body,
# referenced by GetProcAddress or LoadLibrary to resolve API addresses.
IOC_DLL_PATTERN = r"[A-Za-z][A-Za-z0-9_]*\.dll\b"

# Prefix-based pattern for Windows API function names.
# Matches PascalCase APIs like VirtualProtect, CreateProcessA, WinExec.
# After the prefix, requires at least 3 more word chars, optionally
# ending with A/W/Ex/ExA/ExW (ANSI/wide/extended naming conventions).
IOC_API_PREFIX_PATTERN_WINDOWS = (
    r"(?:Create|Open|Read|Write|Close|Delete|Get|Set|Find|Enum|Reg|Win|"
    r"Load|Free|Virtual|Heap|Global|Local|Wait|Sleep|Exit|Terminate|Start|"
    r"Shell|Send|Recv|Connect|Listen|Bind|Accept|WSA|Winsock|Internet|Http|"
    r"Ftp|Crypt|Cert|Nt|Rtl|Ldr|Dll)"
    r"[A-Za-z][A-Za-z0-9]{2,}(?:A|W|Ex|ExA|ExW)?\b"
)

# Prefix-based pattern for Linux syscall wrapper function names.
# Matches lowercase functions like execve, mprotect, setuid, geteuid.
# After the prefix, requires at least 3 more word chars.
# Short functions (< ~7 chars) like mmap, fork, dup2 are not covered.
IOC_API_PREFIX_PATTERN_LINUX = (
    r"(?:exe|mprot|set|get|ch|send|ptr)" r"[A-Za-z][A-Za-z0-9]{2,}\b"
)

# Pattern for Windows file paths in raw bytes.
# Matches drive-letter absolute paths like C:\Windows\System32\cmd.exe.
# Scans raw bytes because printable string extraction may alter
# path separators.
IOC_FILE_PATH_PATTERN_WINDOWS = rb"[A-Za-z]:\\[\\A-Za-z0-9_\-\.\~\\]{3,}"

# Pattern for Linux file paths in raw bytes.
# Matches absolute paths like /bin/sh, /tmp/evil, /etc/passwd.
IOC_FILE_PATH_PATTERN_LINUX = rb"/[A-Za-z0-9_\-\.\~]{3,}(?:/[A-Za-z0-9_\-\.\~]{1,})*"

# Command patterns (Windows)
# LOLBins commonly embedded in Windows shellcode.
IOC_CMD_PATTERNS_WINDOWS = [
    r"^cmd(\.exe)?(\s|$)",
    r"^powershell(\.exe)?(\s|$)",
    r"^cscript(\.exe)?(\s|$)",
    r"^wscript(\.exe)?(\s|$)",
    r"^regsvr32(\.exe)?(\s|$)",
    r"^rundll32(\.exe)?(\s|$)",
    r"^mshta(\.exe)?(\s|$)",
    r"^certutil(\.exe)?(\s|$)",
    r"^bitsadmin(\.exe)?(\s|$)",
    r"/c\s+",
    r"-enc(odedcommand)?\s",
    r"\.ps1(\s|$)",
    r"\.vbs(\s|$)",
    r"\.js(\s|$)",
]

# Command patterns (Linux)
# Shell invocations and utilities commonly embedded in Linux shellcode.
IOC_CMD_PATTERNS_LINUX = [
    r"^/bin/(ba)?sh(\s|$)",
    r"^python(\d)?(\s|$)",
    r"^perl(\s|$)",
    r"^wget(\s|$)",
    r"^curl(\s|$)",
    r"^nc(\s|$)",
    r"^ncat(\s|$)",
    r"/dev/tcp/",
    r"/dev/udp/",
    r"-e\s+(/bin/)?(ba)?sh",
]

# Shellcode validation patterns (Windows)
# Strings commonly found in decoded x86 Windows shellcode.
# Used by MathDecoder to validate decryption candidates.
MATH_SHELLCODE_PATTERNS_WINDOWS = [
    b"http://",
    b"https://",
    b"www.",
    b"cmd",
    b"powershell",
    b".exe",
    b".dll",
    b"LoadLibrary",
    b"GetProcAddress",
    b"CreateProcess",
    b"WinExec",
    b"VirtualAlloc",
    b"VirtualProtect",
    b"kernel32",
    b"ntdll",
    b"ws2_32",
    b"wininet",
    b"urlmon",
    b"svchost",
    b"explorer",
    b"system32",
    b"windows",
    b"ReverseIoc",
    b"Shell",
    b"Recv",
    b"Send",
    b"Connect",
    b"Listen",
    b"Bind",
    b"socket",
    b"recv",
    b"send",
]

# Shellcode validation patterns (Linux)
# Strings commonly found in decoded x86 Linux shellcode.
# Used by MathDecoder to validate decryption candidates.
MATH_SHELLCODE_PATTERNS_LINUX = [
    b"http://",
    b"https://",
    b"www.",
    b"/bin/sh",
    b"/bin/bash",
    b"execve",
    b"mmap",
    b"mprotect",
    b"setuid",
    b"geteuid",
    b"chmod",
    b"chown",
    b"sendfile",
    b"fork",
    b"kill",
    b"dup2",
    b"ptrace",
    b".exe",
    b"socket",
    b"connect",
    b"bind",
    b"listen",
    b"accept",
    b"ReverseIoc",
    b"Shell",
]

# DYNAMIC
HYBRID_ANALYSIS_API_KEY = env.get_env_key("HYBRID_ANALYSIS_API_KEY")
HYBRID_ANALYSIS_BASE_URL = "https://hybrid-analysis.com/api/v2/"
HYBRID_ANALYSIS_ENVIRONMENTS = {
    "Windows 7 32bit": 100,
    "Windows 7 32bit (HWP Support)": 110,
    "Windows 7 64bit": 120,
    "Windows 11 64bit": 140,
    "Windows 10 64bit": 160,
    "Android Static Analysis": 200,
    "Linux (Ubuntu 24.04, 64bit)": 330,
}
HYBRID_ANALYSIS_CHECK_INTERVAL = 5  # seconds
HYBRID_ANALYSIS_MAX_WAIT_TIME = 180  # 3 minutes

# OSINT
# Generic classification terms to filter out of VirusTotal detection
# results when extracting malware family names.
# These labels (e.g., "generic", "trojan", "heuristic") describe the
# category of threat but not the specific family, so they are stripped
# to avoid polluting the family-name pool.
VT_GENERIC_TERMS = [
    "generic",
    "trojan",
    "virus",
    "worm",
    "malware",
    "riskware",
    "pua",
    "adware",
    "agent",
    "heuristic",
    "suspicious",
    "detected",
    "malicious",
]
VIRUSTOTAL_API_KEY = env.get_env_key("VIRUSTOTAL_API_KEY")
