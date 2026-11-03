"""
CoreBytes Configs Module

Central configuration for all analysis components.
All configurable patterns, thresholds, and API settings are defined here
so that tuning detection requires only this file.

Layout:
    - AI: Model and prompt configuration
    - HUMAN GATE: Interactive challenge that guards skipped network stages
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

# Short verdict - the default. Users only want to know in one glance what the
# file does and whether they may run it, so the answer is capped at a few
# sentences (enforced in corebytes.ai.ai.short_verdict, not trusted to the
# model alone) and always ends with the disclaimer below.
AI_PROMPT_SHORT = """
Role: You are CoreBytes, a malware scanner talking to a user who knows nothing about computers.
Goal: Write the short verdict this user reads to decide whether to open a file.
Input: DATA below is a short list of facts about one file.
Format: 2 sentences, plain everyday language. No lists, no headings, no markdown, no technical words, no questions, no offers to help.
Rule 1: Never comment on the data itself - only on the file.
Rule 2: Start with "The file <name> ..." using the file name from DATA.
Rule 3: Say in everyday words what the file wants to do, based on the facts in DATA. Follow the "Scanner result" line: if no threat was found, say that the file looks harmless; never invent a danger that DATA does not show. If DATA lists possible indicators, put at most one of them into the sentence, written exactly as it appears.
Rule 4: DATA ends with a line "Required verdict: ...". Copy that sentence into your answer word for word. It is the scanner's decision, never yours - do not write a different one and do not leave it out.
Rule 5: End with exactly this sentence and nothing after it:
DISCLAIMER: CoreBytes cannot give a 100% guarantee. Have the file checked again before you run it.
"""

# Long report - only when the user asks for it with --long-ai.
AI_PROMPT_STATIC = """
Role: You are an expert in Cybersecurity. You analyse and evaluate retrieved information about a single file for a technical analyst.
Goal: Write the detailed assessment of the file. The received information is marked in DATA: and contains results from OSINT (VirusTotal), Static Malware Analysis and Dynamic Malware Analysis.
Structure:
- Summary: 2-3 sentences saying what the file is and your verdict (malicious / suspicious / false positive).
- What it does: a bullet list of the concrete behaviour found in the data (network targets, files it reads or changes, persistence, encoded or unpacked code). One line per bullet and only indicators that really appear in DATA - never invent a host, a path or a malware name that is not in the data.
- Why it matters: 2-4 sentences explaining in plain words what that means for the person using this computer.
- Recommendation: one sentence - run it, run it only inside the sandbox, or do not run it.
Do not paste raw data dumps, do not ask questions, do not offer to analyse anything else.
"""

# Appended to a short verdict when the model left it out.
AI_DISCLAIMER = (
    "DISCLAIMER: CoreBytes cannot give a 100% guarantee. "
    "Have the file checked again before you run it."
)
# Hard caps for the short verdict (the model is small and chatty by nature).
AI_SHORT_MAX_SENTENCES = 3
AI_SHORT_MAX_CHARS = 420
# Token budget for one short verdict; ~160 tokens is well under a paragraph.
AI_SHORT_MAX_TOKENS = 160

# HUMAN GATE
# The interactive challenge that guards runs with the network stages switched
# off (--no-vt / --no-ha). The challenge uses all four character classes so a
# caller cannot pass by repeating one symbol, and excludes the glyphs below,
# which are easy to misread when typed back by hand.
HUMAN_GATE_LENGTH = 8
HUMAN_GATE_ATTEMPTS = 3
HUMAN_GATE_SPECIALS = "!@#$%&*?+="
HUMAN_GATE_AMBIGUOUS = "Il1O0o"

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

# Analysis cache defaults.
CACHE_DEFAULT_PATH = Path.home() / ".corebytes" / "analysis-cache.json"

# Sandbox monitor
# Behaviour signals the runtime monitor stops a sample for. Entries pair a
# regex with the plain-language finding the user sees; the verdict module
# turns the matches into findings. One table per OS, named <OS>_SANDBOX_SYSCALLS,
# resolved by monitoring.signals.syscall_signals_for_platform, so a new OS
# only needs its own list here plus its detectors folder.
#
# Why there is no sample-output table anymore: an attack technique could
# mislead a simple detector by printing the right words, and honest
# programs crash with the same words (every failed program prints
# "getaddrinfo" or "operation not permitted"). What a program actually
# executes speaks for itself: the entries below match kernel calls, which
# a sample can only satisfy by really acting so — so evading also
# abandoning the behaviour itself.

# Syscall trace table: the signal-based search over what the sample
# *executes*, not what it prints. The strace wrapper (policy flag trace)
# turns every syscall of the confined program into a text line in the
# hidden trace stream, and this table pairs trace regexes with
# plain-language kill reasons. A silent sample cannot opt out: the
# telemetry comes from the tracer, not from the sample. Honeypot hits
# are separate (see SANDBOX_HONEYPOT_FILES); tune these entries like
# any signal table.
#
# Every row is anchored to the *start of a syscall line* via the
# TRACE_LINE_HEAD prefix. That matters because strace quotes byte
# buffers and argv inside call lines: `read(4, "rename(\"/x\",
# \"/y.CRYPT\")")` looks like a ransom rename to a naive substring
# search, and `execve("/bin/sh", ["sh", "-c", "... crontab ..."])` like
# a persistence install - although the sample only printed or read
# those bytes. The anchor makes a match require an actual syscall of
# that name; for execve only the executed path counts, so arguing about
# crontab in a shell script cannot trigger it while running crontab
# always can.
TRACE_LINE_HEAD = r"^[\t ]*(?:\[pid[\t ]+\d+\][\t ]+|\d+[\t ]+)?"

# The syscall family that counts as a *file* statement for the honeypot
# detector: a decoy's basename inside one of these lines is real evidence
# of touching the planted file, while quoted buffer/argv text elsewhere is
# not. Extend the family here; the honeypot head rebuilds itself from this
# list ("openat" covers "open" by backtracking, add names as needed).
TRACE_FILE_SYSCALLS = (
    "open",
    "openat",
    "creat",
    "stat",
    "lstat",
    "statx",
    "fstat",
    "fstatat",
    "newfstatat",
    "access",
    "unlink",
    "unlinkat",
    "link",
    "linkat",
    "readlink",
    "readlinkat",
    "rename",
    "renameat",
    "renameat2",
    "execve",
    "chdir",
)
TRACE_FILE_SYSCALL_HEAD = (
    "(?m:" + TRACE_LINE_HEAD + ")" + r"(?:" + "|".join(TRACE_FILE_SYSCALLS) + r")\("
)
LINUX_SANDBOX_SYSCALLS: list[tuple[str, str, tuple[str, ...]]] = [
    # Honeypot decoys exist in every trace-policy home, so their rows
    # apply to every intent.
    (
        r"(?m:"
        + TRACE_LINE_HEAD
        + r")openat?\([^)]*(?:Documents|Photos|Downloads)[^)]*O_WRONLY",
        "wrote into one of the decoy user folders",
        ("always",),
    ),
    (
        r"(?m:"
        + TRACE_LINE_HEAD
        + r")\brename(?:at2?)?\(.+(?:CRYPT|locked|enc\b|LOCK)",
        "renamed files to an encrypted-looking extension",
        ("always",),
    ),
    (
        r"(?m:" + TRACE_LINE_HEAD + r")unlinkat?\(.+(?:Documents|Photos)/",
        "deleted user files inside the decoy folders",
        ("always",),
    ),
    # The network policy is the user's own security decision: a browser
    # with network host connects by design, a sample in a detonation
    # must not. Only the detonate side carries the connect rule; the
    # network none/no-host policies confine it statically instead.
    (
        r"(?m:" + TRACE_LINE_HEAD + r")connect\(.+sa_family=AF_INET",
        "tried to open an internet connection from a raw socket call",
        ("detonate",),
    ),
    (
        r"(?m:" + TRACE_LINE_HEAD + r")\bptrace\(|process_vm_(?:read|write)v",
        "tried to read another process' memory",
        ("always",),
    ),
    # Persistence the syscall way: executing a scheduler/renaming its
    # binary path, or opening its storage (cron, shell startup files,
    # systemd/autostart/init.d units) for writing. Only the executed
    # path counts - argv text is sample-controlled and lies.
    (
        r"(?m:"
        + TRACE_LINE_HEAD
        + r')(?:execve\("[^"]*|execveat\([^"]*")[^"]*(?:/crontab\b|/systemctl\b|/systemd\b|/etc/rc\.)"',
        "installs itself so that it comes back after a reboot",
        ("always",),
    ),
    (
        r"(?m:"
        + TRACE_LINE_HEAD
        + r")openat?\([^)]*(?:\.[a-z]*shrc\b|bash_profile\b|\.profile\b|autostart|systemd|init\.d\b|rc\.\w+)[^)]*O_(?:WRONLY|RDWR)",
        "installs itself so that it comes back after a reboot",
        ("always",),
    ),
    # Privilege escalation attempts the trace way (seccomp already
    # denies them; the trace line is the evidence).
    (
        r"(?m:"
        + TRACE_LINE_HEAD
        + r")(?:set(?:uid|reuid|resuid|gid|regid|resgid)\(|in[ti]_module\(|unshare\()"
        + "|"
        + r"(?m:"
        + TRACE_LINE_HEAD
        + r')openat?\([^)]*"/dev/(?:k)?mem',
        "tried to get root or kernel access",
        ("always",),
    ),
]

# Windows signal table, filled when the Windows runner lands. Kept as an
# empty list from the start so the windows platform folder of the monitoring
# package resolves without error; add (regex, reason) pairs the same way
# the Linux trace tables above do.
WINDOWS_SANDBOX_SYSCALLS: list[tuple[str, str]] = []

# Syscalls the seccomp filter must allow *for the tracer* when the
# strace wrapper is active: strace sits inside the jail and implements
# its observation through (P)TRACE. These reaches stay confined to the
# jail's own pid namespace only - the sample cannot touch any process
# outside it, and a traced process can never remove its own seccomp
# filter - so the tracer keeps its power while the blast radius stays
# inside the fence.
SANDBOX_TRACE_SYSCALLS = ("ptrace", "process_vm_readv", "process_vm_writev")

# Honeypot files: planted decoys for the detonate intent. The backends
# module bind mounts them read-only into the ephemeral home next to
# the usual user folders whenever the trace flag is on, so touching
# one means the sample went hunting for user data - nothing real is
# ever stored here. Paths are relative to the sandbox home; the honeypot
# detector derives its pattern from this exact list, so the table
# cannot drift out of sync.
SANDBOX_HONEYPOT_FILES = (
    "Documents/invoice_2026_Q4.docx",
    "Documents/contacts_backup.xlsx",
    "Photos/holiday_review.jpg",
)

SANDBOX_HONEYPOT_CONTENT = (
    "This file is a CoreBytes sandbox decoy. It deliberately contains "
    "no real data. If you are reading this, something opened it.\n"
)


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

# CLI

# Evidence report tuning.
# How many lines from the evidence log's end the report shows verbatim.
REPORT_TAIL_LINES = 20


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
# The budget has to beat a cold scan: a file VirusTotal's sandbox has
# never seen needs queue + detonation + report generation, which takes
# several minutes. HA keeps the job running server-side after a timeout,
# so the next run's dedupe serves the finished report in seconds.
HYBRID_ANALYSIS_MAX_WAIT_TIME = 60 * 15  # 15 minutes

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

# Policy defaults (tunable caps for detonate/app/browser behavior).
# memory_mb, pids_max, cpu_percent, timeout are ints (0 = unlimited).
POLICY_DETONATE_MEMORY_MB = 1024
POLICY_DETONATE_PIDS_MAX = 128
POLICY_DETONATE_CPU_PERCENT = 200
POLICY_DETONATE_TIMEOUT = 30

POLICY_APP_MEMORY_MB = 0
POLICY_APP_PIDS_MAX = 1024
POLICY_APP_CPU_PERCENT = 0
POLICY_APP_TIMEOUT = 0

POLICY_BROWSER_MEMORY_MB = 0
POLICY_BROWSER_PIDS_MAX = 8192
POLICY_BROWSER_CPU_PERCENT = 0
POLICY_BROWSER_TIMEOUT = 0

# Root config folder for sandbox policies. Deliberately the same folder
# for every platform: policies live next to each other no matter which
# OS they were written for, and every platform sandbox is constructed
# with this one folder.
SANDBOX_CONFIG_FOLDER = Path().home() / ".corebytes" / "sandbox"

# Names of the per-app artifacts inside an app folder under APPS_DIR:
# run.log is the evidence stream a foreground --log run writes,
# background.log the stream a detached --background worker writes, and
# meta.json the instance registry entry corebytes ps reads.
SANDBOX_RUN_LOG_NAME = "run.log"
SANDBOX_BACKGROUND_LOG_NAME = "background.log"
SANDBOX_INSTANCE_META_NAME = "meta.json"

LINUX_SANDBOX_HOME_FOLDER = "/home/corebytes"

# System trees that make up a normal dynamic runtime. They are mounted
# read-only inside the sandbox with the "-try" variant, so a path that does
# not exist on this distribution is simply skipped.
SANDBOX_RUNTIME_ROOTS = ("/usr", "/lib", "/lib64", "/bin", "/sbin")

# Individual /etc entries a runtime or a GUI program commonly needs
# (loader cache, name resolution, certificates, fonts). They are mounted
# read-only on top of the runtime roots. A missing entry is skipped.
SANDBOX_ETC_ALLOW = (
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "passwd",
    "group",
    "nsswitch.conf",
    "hosts",
    "hostname",
    "resolv.conf",
    "localtime",
    "timezone",
    "machine-id",
    "ssl",
    "pki",
    "ca-certificates",
    "ca-certificates.conf",
    "fonts",
    "fontconfig",
    "mime.types",
    "alternatives",
    "magic",
    "magic.mime",
    "protocols",
    "services",
    "rpc",
)

# Syscalls blocked in seccomp "denylist" mode: allow everything else, deny
# this curated set of escape and kernel primitives. Namespaces already stop
# most of them from succeeding, but the filter turns "fails with EPERM
# anyway" into "cannot even be attempted", and also covers the ones that do
# not need a namespace at all (keyctl, perf_event_open, ...).
SANDBOX_SECCOMP_DENYLIST = (
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "bpf",
    "perf_event_open",
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "init_module",
    "finit_module",
    "delete_module",
    "mount",
    "umount2",
    "open_by_handle_at",
    "name_to_handle_at",
    "pivot_root",
    "chroot",
    "add_key",
    "keyctl",
    "request_key",
    "swapon",
    "swapoff",
    "iopl",
    "ioperm",
    "nfsservctl",
    "unshare",
    "setns",
)

# Syscalls allowed in seccomp "allowlist" mode: everything else is denied.
# Only the calls a simple payload needs are listed, so a complex loader may
# ask for more. Tight, so it is opt-in per policy.
SANDBOX_SECCOMP_ALLOWLIST = (
    "read",
    "write",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "open",
    "openat",
    "openat2",
    "close",
    "close_range",
    "stat",
    "fstat",
    "lstat",
    "newfstatat",
    "statx",
    "access",
    "faccessat",
    "faccessat2",
    "getdents64",
    "mmap",
    "mprotect",
    "munmap",
    "mremap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "rt_sigpending",
    "rt_sigtimedwait",
    "sigaltstack",
    "restart_syscall",
    "getcwd",
    "chdir",
    "fchdir",
    "getpid",
    "getppid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "uname",
    "getrandom",
    "clock_gettime",
    "gettimeofday",
    "time",
    "poll",
    "ppoll",
    "select",
    "pselect6",
    "epoll_create1",
    "epoll_ctl",
    "epoll_wait",
    "epoll_pwait",
    "eventfd2",
    "futex",
    "sched_yield",
    "nanosleep",
    "clock_nanosleep",
    "madvise",
    "prctl",
    "arch_prctl",
    "set_tid_address",
    "set_robust_list",
    "rseq",
    "memfd_create",
    "fcntl",
    "flock",
    "fsync",
    "lseek",
    "dup",
    "dup2",
    "dup3",
    "pipe",
    "pipe2",
    "prlimit64",
    "exit",
    "exit_group",
    "clone",
    "clone3",
    "fork",
    "vfork",
    "execve",
    "execveat",
    "wait4",
    "kill",
    "tgkill",
    "getdents",
    "readlink",
    "readlinkat",
    "umask",
    "mkdir",
    "mkdirat",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "truncate",
    "ftruncate",
    "chmod",
    "fchmod",
    "fchmodat",
    "chown",
    "fchown",
    "utimensat",
    "symlink",
    "symlinkat",
    "link",
    "linkat",
    "fadvise64",
    "getentropy",
)
