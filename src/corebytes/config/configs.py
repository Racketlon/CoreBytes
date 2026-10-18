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

from pathlib import Path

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

# Entropy threshold for PE section analysis (PEFileAnalyzer).
PE_SECTION_HIGH_ENTROPY_THRESHOLD = 5.0

# Decoder analysis.
# Max bytes to decode in brute-force decoders; avoids huge work on large
# binaries. YARA/entropy/raw extraction still see the full section.
DECODER_MAX_DECODE_BYTES = 1024 * 1024

# Math decoder heuristic.
MATH_DECODER_PRINTABLE_THRESHOLD = 0.4

# Unicorn emulator limits (tunable performance/safety caps).
UNICORN_TIMEOUT_MS = 30000
UNICORN_MAX_INSTRUCTIONS = 200000

# YARA analysis.
YARA_THREAT_HIGH_MATCHES = 3
YARA_THREAT_SUSPICIOUS_MATCHES = 1

# IoC extraction/display caps (prevent false-positive floods).
IOC_FP_IP_THRESHOLD = 5
IOC_SHORT_VERDICT_LINE_LIMIT = 140
IOC_SHORT_VERDICT_MAX_CHARS = 220
IOC_SHORT_VERDICT_MAX_SENTENCES = 2

# Network connectivity check timeout (seconds).
NETWORK_CONNECTIVITY_TIMEOUT = 2

# IoC Extractor

# Minimum length for printable ASCII string extraction.
# Strings shorter than this are too ambiguous (e.g. "cmd" is 3 chars
# but "Win" is also 3 chars and appears in legitimate software).
IOC_MIN_STRING_LENGTH = 4

# Pattern to match URLs in extracted strings.
# Any scheme://host is accepted, because malware does not only phone home
# over HTTP: a stageless meterpreter (mettle) stores its configuration in
# plain text as tcp://c2.host:port. The www. alternative still matches
# bare web addresses.
IOC_URL_PATTERN = r'[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s<>"]+|www\.[^\s<>"]+'

# Endpoint pattern for the user-awareness line in the AI overview.
# Deliberately narrow: scheme://dotted-quad-IPv4:port only, so version
# strings or random numbers cannot trigger it. A hit is a fact ("the
# file contains an embedded endpoint") shown to the user; it never
# changes the verdict, because a legitimate app may embed its own
# update server and the sandbox run is what reveals the truth.
IOC_ENDPOINT_PATTERN = r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b"

# Section names whose sizeable symbol/debug tables are decoded-noise
# factories: their "socket structures" and "paths" are ASCII strings,
# not structures. IoC blocks from these sections are always collapsed,
# even when the distinct-IP count stays under IOC_FP_IP_THRESHOLD
# (the threshold only catches big noise pours, a small debug string
# section still leaks raw fake sockaddrs).
IOC_NOISE_SECTION_PREFIXES = (
    ".debug_",
    ".strtab",
    ".symtab",
    ".shstrtab",
    ".comment",
    ".note.",
)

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
HYBRID_ANALYSIS_MAX_WAIT_TIME = 60 * 5  # 5 minutes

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

# SANDBOX
# Sandbox configuration for Linux-based environments.

LINUX_SANDBOX_CONFIG_FOLDER = Path().home() / ".corebytes" / "sandbox"
LINUX_SANDBOX_DEFAULT_PROFILE = """# CoreBytes Sandbox Profile

# Security (non-negotiable)
caps.drop all
nonewprivs
noroot
tracelog

# Network - filtered (override with "net none" to block)
netfilter
protocol unix,inet,inet6,netlink

# D-Bus - filtered (override with "dbus-user none" to block)
dbus-user filter
dbus-user.own org.mozilla.*
dbus-user.own org.mpris.MediaPlayer2.*
dbus-user.own org.gtk.*
dbus-user.own org.gnome.*
dbus-user.talk org.freedesktop.portal.Desktop
dbus-user.talk org.freedesktop.Notifications
dbus-user.talk org.freedesktop.ScreenSaver
dbus-user.talk org.freedesktop.portal.Documents
dbus-user.talk org.freedesktop.DBus

dbus-system none

# Filesystem
private-tmp
private-dev
private-etc @tls-ca,@x11,mailcap,mime.types,os-release,fonts,resolv.conf,hosts,nsswitch.conf,passwd,group,ld.so.cache,ld.so.conf,pango,gtk-3.0,gdk-pixbuf-2.0,icons,xdg
disable-mnt

# Execution
noexec /dev/mqueue
noexec /dev/shm
noexec /run/shm

# Shells - block interactive, allow sh/dash for wrappers
noblacklist ${PATH}/sh
noblacklist ${PATH}/dash
blacklist ${PATH}/bash
blacklist ${PATH}/csh
blacklist ${PATH}/fish
blacklist ${PATH}/ksh
blacklist ${PATH}/mksh
blacklist ${PATH}/oksh
blacklist ${PATH}/tclsh
blacklist ${PATH}/tcsh
blacklist ${PATH}/zsh

# Interpreters - block all
blacklist ${PATH}/python2*
blacklist ${PATH}/python3*
blacklist ${PATH}/perl
blacklist ${PATH}/ruby
blacklist ${PATH}/node
blacklist ${PATH}/lua*
blacklist ${PATH}/php*

# Dangerous tools
blacklist ${PATH}/sudo
blacklist ${PATH}/su
blacklist ${PATH}/doas
blacklist ${PATH}/mount
blacklist ${PATH}/umount
blacklist ${PATH}/fdisk
blacklist ${PATH}/mkfs*
blacklist ${PATH}/fsck*
blacklist ${PATH}/modprobe
blacklist ${PATH}/insmod
blacklist ${PATH}/rmmod
blacklist ${PATH}/lsmod
blacklist ${PATH}/systemctl
blacklist ${PATH}/systemd*
blacklist ${PATH}/ssh
blacklist ${PATH}/scp
blacklist ${PATH}/sftp
blacklist ${PATH}/telnet
blacklist ${PATH}/ftp
blacklist ${PATH}/nc
blacklist ${PATH}/ncat
blacklist ${PATH}/nmap
blacklist ${PATH}/tcpdump
blacklist ${PATH}/wireshark
blacklist ${PATH}/iptables
blacklist ${PATH}/nftables
blacklist ${PATH}/firewalld

# Sensitive files
blacklist ${HOME}/.ssh
blacklist /etc/ssh
blacklist ${HOME}/.gnupg
blacklist ${HOME}/.password-store
blacklist ${HOME}/.keepassxc
blacklist ${HOME}/.keepass
blacklist ${HOME}/.aws
blacklist ${HOME}/.config/gcloud
blacklist ${HOME}/.kube
blacklist ${HOME}/.boto
blacklist ${HOME}/.bitcoin
blacklist ${HOME}/.ethereum
blacklist ${HOME}/.monero
blacklist ${HOME}/wallet.dat
blacklist ${HOME}/.local/share/keyrings
blacklist ${HOME}/.local/share/kwalletd
blacklist ${HOME}/.gnome2/keyrings

# Environment cleanup
rmenv GH_TOKEN
rmenv GITHUB_TOKEN
rmenv AWS_ACCESS_KEY_ID
rmenv AWS_SECRET_ACCESS_KEY
rmenv GOOGLE_APPLICATION_CREDENTIALS
rmenv KUBECONFIG
rmenv DOCKER_HOST
rmenv SSH_AUTH_SOCK

# Includes
noblacklist ${HOME}/.mozilla
noblacklist ${HOME}/.cache/mozilla
ignore read-only ${HOME}/.mozilla/firefox/profiles.ini
include disable-common.inc
include disable-programs.inc
include disable-proc.inc
include disable-write-mnt.inc
"""
