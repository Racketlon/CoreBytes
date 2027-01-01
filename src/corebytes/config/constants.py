"""
CoreBytes Constants Module

Fixed values that follow from an operating-system path or a kernel/library
ABI. They are not meant to be tuned by hand; the settings a user may edit
live in configs.py. Keeping them here means a magic number appears exactly
once, with the explanation next to it.
"""

import os
import signal
import string
import subprocess
import sys
from pathlib import Path

# libseccomp / seccomp action encoding.
#
# A seccomp filter action is a 32-bit value. The upper 16 bits are the
# action tag the kernel acts on (SECCOMP_RET_*); the lower 16 bits are a
# payload. For SECCOMP_RET_ERRNO the payload is the errno the blocked
# syscall returns to the program:
#
#     allow   0x7FFF0000            run the syscall        SECCOMP_RET_ALLOW
#     errno   0x00050000 | errno    fail with that errno   SECCOMP_RET_ERRNO
#
# Example: to fail a syscall with EPERM (errno 1):
#     0x00050000 | 1  ==  0x00050001
#
# These numbers are part of the kernel ABI (linux/seccomp.h) and mirrored
# by libseccomp, so they never change between releases.
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO = 0x00050000
SCMP_ERRNO_MASK = 0x0000FFFF

# One mebibyte, used to turn a "memory in MB" setting into bytes.
MIB = 1024 * 1024

# The XDG runtime directory of the current user. Session sockets (Wayland,
# PipeWire, PulseAudio, D-Bus) live under this path. The value only makes
# sense where XDG exists: os.getuid() is a POSIX call, so the constant
# becomes None on Windows (the Linux sandbox backends are the only
# consumers and never run there).
RUNTIME_DIR = f"/run/user/{os.getuid()}" if hasattr(os, "getuid") else None

# --- Privileged helper IPC (must stay in step with the Rust side) ---
# The wire-protocol version the Python client speaks to the Rust helper. It
# MUST equal corebytes_schema::helper::HELPER_PROTOCOL_VERSION; a mismatch is a
# parse error and the client fails closed (invariant 9), never "run anyway".
HELPER_PROTOCOL_VERSION = 1

# The Unix socket the root helper (corebytes-helper --serve) listens on. A
# fixed, structural OS path matching the systemd unit in packaging/linux/;
# the helper's own DEFAULT_CGROUP_ROOT lives on the Rust side.
HELPER_SOCKET_PATH = "/run/corebytes/helper.sock"

# Where CoreBytes keeps everything that is neither a config file nor a
# cache: per-app sandbox home folders (persistent home_mode) and the
# honeypot seed folder. Everything CoreBytes owns lives under ~/.corebytes
# so an uninstall/inspection never has to hunt across the system.
# Overridable so a test or a different install location does not touch the
# real user data.
APPS_DIR = Path(
    os.environ.get(
        "CORE_BYTES_APPS_DIR",
        Path.home() / ".corebytes" / "apps",
    )
)

# Per-app-box persistent data (Phase 3). Each app box keeps its home and state
# under ~/.corebytes/boxes/<profile>/ so a box's writes never touch the real
# home folder. Overridable for tests. Separate from APPS_DIR (malware-analysis
# sandbox homes) because an app box is an everyday, persistent environment.
BOXES_DIR = Path(
    os.environ.get(
        "CORE_BYTES_BOXES_DIR",
        Path.home() / ".corebytes" / "boxes",
    )
)

# The app-box profile schema version the loader understands. Profiles are
# untrusted data; a profile whose schema_version differs is rejected (fail
# closed), never guessed at. Bumped only on an incompatible format change.
PROFILE_SCHEMA_VERSION = 1

# The hostname set inside every app box. A new UTS namespace (from
# --unshare-all) still inherits the host's hostname, so bwrap is told an
# explicit, neutral name. Without this the real host name leaks to anything
# running in the box -- observed in the lab as the host's name showing up in
# `uname`/`hostname` and in a C2 implant's check-in. Deliberately generic: it
# names neither the host nor the box's purpose.
BOX_HOSTNAME = "sandbox"

# The delegated cgroup v2 base the helper manages app-box instances under. Must
# equal the Rust helper's DEFAULT_CGROUP_ROOT and the systemd unit's
# --cgroup-root; the launcher writes a box's bwrap pid into
# <HELPER_CGROUP_ROOT>/<name>/cgroup.procs (which the helper delegated).
HELPER_CGROUP_ROOT = "/sys/fs/cgroup/corebytes.slice"

# Where app-box profiles are looked up, user profiles first. User profiles live
# under ~/.corebytes/profiles/<os>/; the official ones ship with CoreBytes. The
# official location is overridable (the installer copies them to a system path);
# the fallback resolves the repo's profiles/ when running from a source tree.
USER_PROFILES_DIR = Path(
    os.environ.get(
        "CORE_BYTES_USER_PROFILES_DIR",
        Path.home() / ".corebytes" / "profiles",
    )
)
# In a PyInstaller build the package lives inside the bundle, so the repo-root
# fallback (parents[3]) does not exist; the official profiles ship as bundled
# data under sys._MEIPASS/profiles instead (the build adds profiles/ there). The
# env var still wins, so an installer can point OFFICIAL_PROFILES_DIR at a system
# path. _MEIPASS is set in both onefile (temp extraction) and onedir (_internal).
if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    _OFFICIAL_PROFILES_FALLBACK = Path(sys._MEIPASS) / "profiles"
else:
    _OFFICIAL_PROFILES_FALLBACK = Path(__file__).resolve().parents[3] / "profiles"
OFFICIAL_PROFILES_DIR = Path(
    os.environ.get("CORE_BYTES_PROFILES_DIR", _OFFICIAL_PROFILES_FALLBACK)
)

# User settings (Phase 4). A single JSON file under ~/.corebytes holds the
# user's overrides for the tunable values in configs.py (entropy level, Hybrid
# Analysis timeout, which monitorings are on, ...). It is *user* configuration,
# read at startup and never from a sample; only the curated allowlist in
# config/settings.py may be overridden, and never a confinement knob. Overridable
# for tests so a run never touches the real user's settings.
SETTINGS_PATH = Path(
    os.environ.get(
        "CORE_BYTES_SETTINGS_PATH",
        Path.home() / ".corebytes" / "settings.json",
    )
)

# Extensible monitor plugins (Phase 4). A folder the user can drop their OWN
# runtime Monitor plugins into: one subfolder per monitor,
# ``~/.corebytes/monitors/<Name>/`` containing a Python module that defines a
# ``monitoring.base.Monitor`` subclass. CoreBytes auto-loads each at analysis
# start (see ``monitoring/plugins.py``). These are the user's own local code
# (like a policy or profile they authored), run in-process - NOT downloaded data
# and never a sample's bytes. Loading is fail-closed: a plugin that cannot import
# or instantiate is skipped (the error is surfaced to the CLI/GUI), never
# crashing analysis. Overridable for tests.
MONITORS_DIR = Path(
    os.environ.get(
        "CORE_BYTES_MONITORS_DIR",
        Path.home() / ".corebytes" / "monitors",
    )
)

# Unicorn emulator memory layout (fixed structural addresses).
# These are implementation defaults; changing them requires ensuring shellcode
# offsets still behave as expected.
#
#     0x0000    +------------------------+
#               |     Unmapped region    |
#     0x1000    +------------------------+ CODE_BASE
#               | Code section (1MB)     | Shellcode mapped here; execution
#               |                        | starts and decoding happens
#     0x200000  +------------------------+ STACK_BASE
#               | Stack section (64KB)   | Grows downward (toward 0x0)
#     0x300000  +------------------------+ HEAP_BASE
#               | Heap section (1MB)     | Dynamic memory allocations
#
# The addresses were chosen for compatibility with real shellcode:
# - CODE_BASE  = 0x1000    Standard address for shellcode that jumps to
#                          itself; unlikely to collide with decoder state.
# - STACK_BASE = 0x200000  Far from code to avoid overlap; per UNICORN_STACK_SIZE.
# - HEAP_BASE  = 0x300000  Extra writable region for shellcode that allocates
#                          buffers via hardcoded offsets.
# - The initial ESP/RSP is STACK_BASE + 0x2000: 8 KB of stack room to grow
#   downward before any push runs into unmapped memory.
UNICORN_CODE_BASE = 0x1000
UNICORN_STACK_BASE = 0x200000
UNICORN_HEAP_BASE = 0x300000
UNICORN_MEMORY_SIZE = 0x100000
UNICORN_STACK_SIZE = 0x10000

# File hashing defaults.
HASHING_MD5_BLOCK_SIZE = 4096

# Cache file permissions (fixed security settings).
CACHE_MODE_DIR = 0o700
CACHE_MODE_FILE = 0o600

# The errno a blocked syscall returns. EPERM (1) is the same "operation not
# permitted" a namespace would produce anyway, so a program written to
# handle a failed syscall sees no difference.
SCMP_EPERM = 1

# Maximum size of an evidence log that the report will scan for trace events.
# If the log exceeds this, the event count is skipped to avoid excessive
# I/O or OOM on massive strace streams.
LARGE_LOG_BYTES = 32 * 1024 * 1024

# Syscall names bwrap prints when it refuses to start. They mean the
# program did not run at all, which is different from the program exiting
# with a non-zero code after it started. Extendable for contributed
# backends (Windows Job Object errors, libvirt errors, ...).
SANDBOX_LAUNCH_FAILURE_PATTERNS = (
    "bwrap: ",
    "Creating new namespace failed",
    "setting up uid map failed",
    "New namespace failed",
)

# Exit codes that mean the SAMPLE itself never ran, even though the sandbox
# backend started cleanly: 126 is "found but not executable / permission denied"
# - the common case for a freshly downloaded sample that was never made
# executable - and 127 is "command not found". A detonation that ends on one of
# these produced NO behavioural evidence (the sample never executed), so it must
# read as inconclusive, never clean (see sandbox.run, which appends the trusted
# inconclusive marker the verdict layer reads). These are fixed POSIX shell/exec
# conventions, so they live here next to the backend launch-failure patterns
# rather than in the tunable config.
SANDBOX_SAMPLE_NOEXEC_CODES = (126, 127)

# The sentinel the Linux backend returns in place of an exit code when the
# sandbox could not be launched at all (run() raised SandboxLaunchError /
# RuntimeError, so there is no SandboxResult and no process exit code to
# report). It is distinct from a real negative signal code (a SIGTERM kill is
# -15, a SIGKILL -9): those mean the sample ran and was killed, this means it
# never started. The result renderer keys on exactly this value to print
# "run did not start" instead of a signal summary.
SANDBOX_NO_START_SENTINEL = -1

# The Sysmon event channel is a provider path, not a setting: the name
# follows from how sysmon64.exe registers its manifest, exactly like the
# seccomp action encodings follow from the kernel ABI. It exists only
# when Sysmon is installed, which the trace module reports as a fixed
# condition ("Sysmon missing"), not a preference.
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

# Sysmon event ids mapped to the pseudo-syscall name the trace line
# gets. The ids are part of the Sysmon manifest, one release stable; the
# names are the project's vocabulary and appear verbatim in config
# tables and diagnostics. Events outside this map (clipboard, error,
# heartbeats) exist only inside Sysmon and stay invisible on purpose:
# every kept event is one more regex the tables would have to answer.
SYSMON_EVENT_NAMES: dict[int, str] = {
    1: "process_create",
    3: "connect",
    5: "process_terminate",
    6: "driver_load",
    8: "create_remote_thread",
    9: "raw_access_read",
    10: "process_access",
    11: "file_create",
    12: "registry_add",
    13: "registry_set",
    14: "registry_rename",
    15: "file_create_stream_hash",
    17: "pipe_create",
    22: "dns_query",
    23: "file_delete",
    25: "process_tamper",
    26: "file_delete_detected",
    27: "file_block_executable",
}

# The event-data field names each Sysmon event uses to name the acting
# process (most name Image, cross-process events name SourceImage).
# Ancestry filtering keys on these, so they follow the manifest.
SYSMON_IMAGE_FIELDS = ("Image", "SourceImage")

# Sysmon bookkeeping fields every event carries (guids, render time,
# rule names). They never belong into a trace line the user or a signal
# row sees; ParentImage joins the render drops only after the ancestry
# filter has steered with it.
SYSMON_DROPPED_FIELDS = (
    "ProcessGuid",
    "ParentProcessGuid",
    "UtcTime",
    "RuleName",
)
SYSMON_RENDER_DROPPED_FIELDS = (*SYSMON_DROPPED_FIELDS, "ParentImage")

# Fields the render lifts to the front of the line, right behind the
# image. Process-create lines carry real system version strings
# ("10.0.26100 (WinBuild.160101.0800)") whose parentheses would stop a
# `[^)]*` scan cold: a row that anchors on command_line behind
# file_version never reaches it. The command line - the field the
# persistence and shadow-copy rows read - is the one that must always
# be reachable, so it leads the data fields.
SYSMON_RENDER_FIELD_PRIORITY = ("CommandLine",)

# Human gate alphabet parts. The gate builds its challenge with one symbol
# from each class, so a guesser cannot pass by repeating a single class.
HUMAN_GATE_LOWER = string.ascii_lowercase
HUMAN_GATE_UPPER = string.ascii_uppercase
HUMAN_GATE_DIGITS = string.digits

# Persistent .env used by setup and installed (packaged) runs.
COREBYTES_USER_ENV = Path.home() / ".corebytes" / ".env"

# Lifecycle statuses that are terminal and safe to clean up after a run ends.
# "refused" is terminal too: the worker declined to detonate a file whose bytes
# already carry a standing malicious verdict, so there is nothing to wait on.
TERMINAL_STATUSES = frozenset(
    {"completed", "failed", "stopped", "timedout", "lost", "refused"}
)

# Reserved key for the trusted, structured YARA verdict the engine attaches to
# the static-analysis result list. The verdict, the AI brief and the GUI card
# read the file's YARA maliciousness from this dict element - never from a
# regex over the per-section free text, which embeds attacker-controlled
# section names and decoded indicator strings that could forge or hide a match.
STATIC_YARA_MARKER_KEY = "__yara_verdict__"

# Reserved key for the trusted, structured document verdict the engine attaches
# to the static-analysis result list for a document (PDF/Office/OLE/RTF). Like
# the YARA marker it is a dict element, never free text, so the verdict and the
# AI brief read a document's maliciousness from here and a crafted sample cannot
# forge or hide it. It is set True only on a high-confidence *execution*
# indicator (a decompiled macro or a launch/JS action carrying powershell,
# cmd.exe, WScript.Shell, ...), which does not occur in benign documents -
# never on a mere structural hint such as "has a macro" (CLAUDE.md §2.5).
STATIC_DOCUMENT_MARKER_KEY = "__document_verdict__"

# Document format magic signatures. Fixed identifiers the static document
# inspector reads from a file's first bytes to route it to the right parser,
# so they belong with the other fixed structural constants, not in configs.py.
# A PDF header may legally sit a few bytes in, so the inspector searches for
# PDF_MAGIC within the opening window rather than requiring it at offset 0.
PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"  # OOXML (docx/xlsx/pptx) containers are ZIP archives
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # legacy compound documents
RTF_MAGIC = b"{\\rtf"
# Bytes to read when sniffing a PDF header (the spec allows leading bytes).
DOCUMENT_MAGIC_WINDOW = 1024

# The exit code the sandbox reports whenever it throws the box out
# from under the sample: Sandboxie's own /terminate returns this
# DBG_TERMINATE_PROCESS code through Start.exe, so "the run did not
# end on its own" shows the way the Linux kill path shows - a distinct
# non-zero code that is not the sample's choice.
SANDBOXIE_KILL_EXIT_CODE = 1073807364

# The evidence stream the sandbox tail produces, named once from the
# host OS: Windows has no strace, so the tail is the Sysmon event
# stream; everywhere else it is the strace pipe. The prefix keeps a
# --debug stream or a run.log readable - every trace line wears it, so
# a reader can tell the evidence stream apart from the sample's own
# printed output. Computed once at import; the host does not change
# while CoreBytes runs.
TRACE_TOOL = "sysmon" if os.name == "nt" else "strace"
TRACE_PREFIX = f"[{TRACE_TOOL}] "

# The box gets a project prefix so user boxes never collide with it.
# The DRIVER's ini parser allows only A-Z a-z 0-9 _ in section names
# (Box_IsValidName, core/drv/box.c): a hyphen anywhere in a section
# makes the whole Sandboxie.ini fail to parse (SBIE1405) and every
# launch by that box name then fails with "Invalid box name parameter".
# The name stays short because Sandboxie caps box names below 64
# characters.
BOX_PREFIX = "corebytes_"
BOX_NAME_MAX = 32

# App boxes (Phase 3/4, Windows) get a distinct Sandboxie box-name prefix so a
# persistent app box can never collide with a disposable detonation box of the
# same underlying name. Same section-name charset rule as BOX_PREFIX above.
APP_BOX_PREFIX = "corebytesapp_"

# The in-box minimal-environment launcher (corebytes_box_launcher, Rust). A
# detonation sample is not launched directly: Sandboxie rebuilds a *directly*
# launched process's environment from the registry (HKLM/HKCU\Environment), so a
# sample launched directly still reads the analyst's registry PATH/OneDrive/etc.
# (an identity residual). Instead CoreBytes launches this tiny binary as the box
# target; Sandboxie rebuilds *its* environment (which it discards) and the
# launcher re-execs the real sample with only the explicit, identity-free env
# CoreBytes passes it on the command line - the Windows twin of bwrap's
# --clearenv + --setenv. The launcher must run from a ReadFilePath'd, non-closed
# folder, so it is copied beside the sample (whose parent the detonate box
# re-opens read-only) for each run and removed afterwards. The file ships inside
# the package under sandbox/windows/bin/ (built from rust/corebytes_box_launcher,
# never committed); _BOX_LAUNCHER_DIR names that packaged location.
WINDOWS_BOX_LAUNCHER_NAME = "cb_box_launcher.exe"
_BOX_LAUNCHER_DIR = "bin"

# Private dispatch variable for the detached worker, used only by the
# frozen POSIX build: _spawn_background starts a second copy of corebytes
# with this variable set. It is not a CLI argument - arguments.py stays
# untouched, a user never types it, and a sample argument cannot collide
# with it. bwrap clears the environment inside the sandbox, so the value
# never reaches the detonated program.
WORKER_ENV = "COREBYTES_WORKER"

# Logo files the GUI tries in order, relative to the bundle root. Fixed
# resource names, not user settings.
LOGO_CANDIDATES = ("Logo/Logo.png", "Logo/Logo.ico", "Logo/Logo.jpeg")

# A custom profile becomes a .toml file name in the sandbox config folder,
# so only a plain file stem is admitted. detonate/app/browser are reserved
# by the policy vocabulary, not by this pattern.
PROFILE_NAME_PATTERN = r"[A-Za-z0-9 _-]+"

# The GUI has no console. Every Windows helper process (tasklist, wevtutil,
# Start.exe /listpids, /terminate, /reload, ...) would otherwise allocate a
# brief console window of its own. Passing this creation flag keeps the
# desktop clean; it is zero on POSIX and ignored there.
NO_WINDOW_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Mapping from integer signal numbers used in exit codes to labels.
# Windows's signal module only carries the handful of POSIX names the
# subprocess module defines equivalents for (SIGTERM, SIGINT, ...), so
# names it does not know are skipped instead of crashing the import.
SIGNAL_NAME = {
    int(getattr(signal, name)): name.removeprefix("SIG")
    for name in (
        "SIGHUP",
        "SIGINT",
        "SIGQUIT",
        "SIGILL",
        "SIGABRT",
        "SIGBUS",
        "SIGFPE",
        "SIGKILL",
        "SIGSEGV",
        "SIGPIPE",
        "SIGTERM",
        "SIGSYS",
    )
    if hasattr(signal, name)
}
