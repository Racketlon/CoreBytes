"""
Sandbox Policy Module

A policy describes everything one program may do inside the sandbox:
which files it can read and change, whether it gets network or a GUI
session and how much CPU, memory and time it may use.

A policy is plain data, never code, so the CLI can show and edit it. The engine translates it into kernel features.

A policy knows three program classes, called an intent:

    detonate   an untrusted sample: offline, throw-away home, hard caps
    app        a trusted offline tool: persistent home, no hard caps
    browser    a GUI program with network and session access
"""

from pathlib import Path
import tomllib
from dataclasses import dataclass, field, replace

from corebytes.config.configs import (
    SANDBOX_CONFIG_FOLDER,
    POLICY_APP_CPU_PERCENT,
    POLICY_APP_MEMORY_MB,
    POLICY_APP_PIDS_MAX,
    POLICY_APP_TIMEOUT,
    POLICY_BROWSER_CPU_PERCENT,
    POLICY_BROWSER_MEMORY_MB,
    POLICY_BROWSER_PIDS_MAX,
    POLICY_BROWSER_TIMEOUT,
    POLICY_DETONATE_CPU_PERCENT,
    POLICY_DETONATE_MEMORY_MB,
    POLICY_DETONATE_PIDS_MAX,
    POLICY_DETONATE_TIMEOUT,
)

INTENTS = ("detonate", "app", "browser")
NETWORK_MODES = ("none", "host")
SECCOMP_MODES = ("off", "denylist", "allowlist")
HOME_MODES = ("persistent", "tmpfs")


@dataclass
class Policy:
    """
    One permission sheet for one program.

    Attributes:
        name: Policy name, also used as the private home directory name.
        intent: Program class, one of INTENTS.
        network: "none" blocks all network, "host" shares the host network.
        fs_read: Host paths the program may read (read-only inside).
        fs_write: Host paths the program may change (read-write inside).
        home_mode: "persistent" keeps the home across runs - for trusted
            programs (app/browser) that is the user's real home, so apps
            find their config in ~/.config exactly like on the host; an
            untrusted detonate run stays with its private per-policy
            home. "tmpfs" throws the home away after the run.
        gui: Expose the X11/Wayland socket and the GPU device.
        audio: Expose the PipeWire/PulseAudio socket.
        dbus: Expose a filtered session bus instead of the raw host bus.
        dbus_talk: D-Bus names the program may talk to when dbus is set.
        seccomp: Syscall filter mode, see SECCOMP_MODES.
        trace: Run the sample under the strace wrapper so every syscall
            becomes visible in the evidence stream (and the tracer's
            syscalls are unblocked in seccomp).
        no_new_userns: Block nested user namespaces (a common escape step).
        memory_mb: Memory cap in MB, 0 means unlimited.
        pids_max: Process cap, 0 means unlimited.
        cpu_percent: CPU quota in percent, 0 means unlimited.
        timeout: Wall-clock cap in seconds, 0 means no cap.
    """

    name: str
    intent: str = "detonate"
    network: str = "none"
    fs_read: list[str] = field(default_factory=list)
    fs_write: list[str] = field(default_factory=list)
    home_mode: str = "tmpfs"
    gui: bool = False
    audio: bool = False
    dbus: bool = False
    dbus_talk: list[str] = field(default_factory=list)
    seccomp: str = "denylist"
    trace: bool = False
    no_new_userns: bool = True
    memory_mb: int = 1024
    pids_max: int = 128
    cpu_percent: int = 200
    timeout: int = 30

    def __post_init__(self) -> None:
        """
        Validate the policy and raise PolicyError on a bad value.

        We validate here so a broken policy fails before the engine
        starts a process, not somewhere in the middle of the run.
        """
        if self.intent not in INTENTS:
            raise PolicyError(f"intent must be one of {INTENTS}, got {self.intent!r}")
        if self.network not in NETWORK_MODES:
            raise PolicyError(
                f"network must be one of {NETWORK_MODES}, got {self.network!r}"
            )
        if self.seccomp not in SECCOMP_MODES:
            raise PolicyError(
                f"seccomp must be one of {SECCOMP_MODES}, got {self.seccomp!r}"
            )
        if self.home_mode not in HOME_MODES:
            raise PolicyError(
                f"home_mode must be one of {HOME_MODES}, got {self.home_mode!r}"
            )
        for label, value in (
            ("memory_mb", self.memory_mb),
            ("pids_max", self.pids_max),
            ("cpu_percent", self.cpu_percent),
            ("timeout", self.timeout),
        ):
            if value < 0:
                raise PolicyError(f"{label} must be >= 0 (0 = unlimited)")

    def expand(self) -> "Policy":
        """
        Return a copy with every ~ in a path field replaced by the home dir.

        The engine needs absolute paths because they are mounted into a
        namespaced filesystem where ~ would resolve to the wrong place.

        Returns:
            Policy: A new policy with expanded read and write paths.
        """
        return replace(
            self,
            fs_read=[str(Path(p).expanduser()) for p in self.fs_read],
            fs_write=[str(Path(p).expanduser()) for p in self.fs_write],
        )


class PolicyError(ValueError):
    """Raised when a policy is invalid or inconsistent."""


def default_policy(intent: str = "detonate", name: str | None = None) -> Policy:
    """
    Build the built-in policy for one intent.

    The detonate intent is the tightest: no network, an ephemeral home
    and hard resource caps, meant for an untrusted malware sample.
    The app intent keeps a persistent home and drops the hard caps so a
    normal tool is not killed mid-way. The browser intent adds network,
    GUI, audio and a filtered D-Bus session.

    Args:
        intent (str): One of "detonate", "app" or "browser".
        name (str | None): Policy name, defaults to the intent name.

    Returns:
        Policy: The policy with the defaults for that intent.

    Raises:
        PolicyError: If the intent is unknown.
    """
    if intent == "detonate":
        # trace on: an untrusted sample is watched, not trusted. The
        # strace wrapper feeds the syscall signal table and the honeypot
        # detector, the only streams a silent (printf-free) sample
        # cannot talk its way around.
        return Policy(name=name or "detonate", intent="detonate", trace=True)

    if intent == "app":
        return Policy(
            name=name or "app",
            intent="app",
            network="none",
            home_mode="persistent",
            seccomp="denylist",
            memory_mb=POLICY_APP_MEMORY_MB,
            pids_max=POLICY_APP_PIDS_MAX,
            cpu_percent=POLICY_APP_CPU_PERCENT,
            timeout=POLICY_APP_TIMEOUT,
        )

    if intent == "browser":
        return Policy(
            name=name or "browser",
            intent="browser",
            network="host",
            home_mode="persistent",
            fs_read=["/etc/ssl", "/etc/pki"],
            fs_write=["~/Downloads"],
            gui=True,
            audio=True,
            dbus=True,
            dbus_talk=[
                "org.freedesktop.portal.Desktop",
                "org.freedesktop.portal.Documents",
                "org.freedesktop.Notifications",
                "org.freedesktop.ScreenSaver",
                "org.a11y.Bus",
            ],
            seccomp="denylist",
            # Browsers start their own sandbox and need nested user
            # namespaces for it; the outer namespace still contains them.
            no_new_userns=False,
            memory_mb=POLICY_BROWSER_MEMORY_MB,
            pids_max=POLICY_BROWSER_PIDS_MAX,
            cpu_percent=POLICY_BROWSER_CPU_PERCENT,
            timeout=POLICY_BROWSER_TIMEOUT,
        )

    raise PolicyError(f"unknown intent {intent!r}, expected one of {INTENTS}")


def detonate_policy(file_path: Path) -> Policy:
    """
    Build a detonate policy that exposes only the sample's own folder.

    The sample folder is mounted read-only so the binary itself is
    visible inside the sandbox. The real home directory, secrets and the
    network stay absent.

    Args:
        file_path (Path): The sample that will be run.

    Returns:
        Policy: A detonate policy with the sample folder readable.
    """
    sample = Path(file_path).resolve()
    return Policy(
        name=f"sample-{sample.stem}",
        intent="detonate",
        network="none",
        fs_read=[str(sample.parent)],
        fs_write=[],
        home_mode="tmpfs",
        seccomp="denylist",
        trace=True,
        no_new_userns=True,
        memory_mb=POLICY_DETONATE_MEMORY_MB,
        pids_max=POLICY_DETONATE_PIDS_MAX,
        cpu_percent=POLICY_DETONATE_CPU_PERCENT,
        timeout=POLICY_DETONATE_TIMEOUT,
    )


def load_policy(path: Path) -> Policy:
    """
    Read and validate a policy from a TOML file.

    Args:
        path (Path): Path to the TOML policy file.

    Returns:
        Policy: The policy described by the file.

    Raises:
        PolicyError: If the file contains an unknown key or misses a name.
    """
    with path.open("rb") as handle:
        raw = tomllib.load(handle)

    known = {
        "name",
        "intent",
        "network",
        "fs_read",
        "fs_write",
        "home_mode",
        "gui",
        "audio",
        "dbus",
        "dbus_talk",
        "seccomp",
        "trace",
        "no_new_userns",
        "memory_mb",
        "pids_max",
        "cpu_percent",
        "timeout",
    }
    unknown = set(raw) - known
    if unknown:
        raise PolicyError(f"unknown keys in {path.name}: {sorted(unknown)}")
    if "name" not in raw:
        raise PolicyError(f"policy {path.name} is missing 'name'")

    return Policy(
        name=str(raw["name"]),
        intent=str(raw.get("intent", "detonate")),
        network=str(raw.get("network", "none")),
        fs_read=[str(p) for p in raw.get("fs_read", [])],
        fs_write=[str(p) for p in raw.get("fs_write", [])],
        home_mode=str(raw.get("home_mode", "tmpfs")),
        gui=bool(raw.get("gui", False)),
        audio=bool(raw.get("audio", False)),
        dbus=bool(raw.get("dbus", False)),
        dbus_talk=[str(p) for p in raw.get("dbus_talk", [])],
        seccomp=str(raw.get("seccomp", "denylist")),
        trace=bool(raw.get("trace", False)),
        no_new_userns=bool(raw.get("no_new_userns", True)),
        memory_mb=int(raw.get("memory_mb", 1024)),
        pids_max=int(raw.get("pids_max", 128)),
        cpu_percent=int(raw.get("cpu_percent", 200)),
        timeout=int(raw.get("timeout", 30)),
    )


def resolve_policy(file_path: Path, config_folder: Path | None = None) -> Policy:
    """
    Build the policy a specific file runs under.

    A companion TOML named after the file stem in the config folder wins
    (e.g. ``~/.corebytes/sandbox/image_meta.toml``), so a backend tool can
    be granted exactly the folders it needs (fs_read / fs_write) and
    nothing else: a path outside that scope does not exist inside the
    sandbox, so a path traversal or an LFI cannot leave it.

    One grant is implicit and cannot be lost, otherwise nothing would
    ever execute: for the detonate intent the sample's own folder is
    always readable, because the file that must run lives there; an app
    binary sits in the standard runtime trees instead. Without a
    companion policy the sample gets the hard detonate default, which can
    read exactly that folder.

    Args:
        file_path (Path): The sample that will run.
        config_folder (Path | None): Folder with saved policies; defaults
            to the sandbox config folder of the current user.

    Returns:
        Policy: The resolved, validated policy.

    Raises:
        PolicyError: If a companion TOML is invalid.
    """
    folder = config_folder or SANDBOX_CONFIG_FOLDER
    candidate = folder / f"{Path(file_path).stem}.toml"
    if not candidate.exists():
        return detonate_policy(file_path)

    policy = load_policy(candidate)
    if policy.intent == "detonate":
        sample_folder = str(Path(file_path).resolve().parent)
        if sample_folder not in policy.fs_read:
            policy.fs_read.append(sample_folder)
    return policy


def describe(policy: Policy) -> dict[str, object]:
    """
    Return the key settings of a policy object.

    Args:
        policy (Policy): The policy to describe.

    Returns:
        dict[str, object]: A short, readable policy summary.
    """
    return {
        "name": policy.name,
        "intent": policy.intent,
        "network": policy.network,
        "fs_read": ", ".join(policy.fs_read) or "none",
        "fs_write": ", ".join(policy.fs_write) or "none",
        "home": policy.home_mode,
        "gui": policy.gui,
        "audio": policy.audio,
        "dbus": policy.dbus,
        "dbus_talk": policy.dbus_talk,
        "seccomp": policy.seccomp,
        "trace": "strace" if policy.trace else "off",
        "userns": "disabled" if policy.no_new_userns else "allowed",
        "memory_mb": policy.memory_mb,
        "pids_max": policy.pids_max,
        "cpu_percent": policy.cpu_percent,
        "timeout": policy.timeout,
    }


def describe_policy(file_path: Path, intent: str = "detonate") -> dict[str, object]:
    """
    Return the key settings of the policy a file would run under.

    This only builds the policy, it never runs anything, so the CLI can
    show what will happen before the user confirms.

    Args:
        file_path (Path): The sample that would be run.
        intent (str): The intent to describe, defaults to "detonate".

    Returns:
        dict[str, object]: A short, readable policy summary.
    """
    if intent == "detonate":
        policy = detonate_policy(file_path)
    else:
        policy = default_policy(intent)

    return describe(policy)


def _toml_string(value: str) -> str:
    """
    Render one string as a quoted TOML string literal.

    Args:
        value (str): The raw string.

    Returns:
        str: The value inside double quotes with escapes applied.
    """
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def policy_to_toml(policy: Policy) -> str:
    """
    Render a policy into the TOML body CoreBytes can load back.

    Every field is written out explicitly, so the generated file is the
    documentation of its own permissions and stays valid even when the
    built-in defaults change later.

    Args:
        policy (Policy): The policy to render.

    Returns:
        str: The TOML text for a .toml policy file.
    """
    paths = lambda values: "[ " + ", ".join(_toml_string(str(p)) for p in values) + " ]"
    flag = lambda on: "true" if on else "false"

    lines = [
        "# CoreBytes sandbox policy",
        "# Edit with:  corebytes --policy <file>",
        f"name = {_toml_string(policy.name)}",
        f"intent = {_toml_string(policy.intent)}",
        f"network = {_toml_string(policy.network)}",
        f"fs_read = {paths(policy.fs_read)}",
        f"fs_write = {paths(policy.fs_write)}",
        f"home_mode = {_toml_string(policy.home_mode)}",
        f"gui = {flag(policy.gui)}",
        f"audio = {flag(policy.audio)}",
        f"dbus = {flag(policy.dbus)}",
        f"dbus_talk = {paths(policy.dbus_talk)}",
        f"seccomp = {_toml_string(policy.seccomp)}",
        f"trace = {flag(policy.trace)}",
        f"no_new_userns = {flag(policy.no_new_userns)}",
        f"memory_mb = {policy.memory_mb}",
        f"pids_max = {policy.pids_max}",
        f"cpu_percent = {policy.cpu_percent}",
        f"timeout = {policy.timeout}",
    ]
    return "\n".join(lines) + "\n"


def save_policy(
    policy: Policy,
    file_name: str,
    config_folder: Path | None = None,
) -> Path:
    """
    Write a policy into the sandbox config folder and prove it loads.

    The file is named after the file stem the pipeline looks up (e.g.
    ``image_meta.toml``), not after the policy name, so CoreBytes finds
    it again on the next run. The saving is a full round trip: the file
    is loaded back with load_policy and the fields must match, so an
    editor can never save a policy that breaks the sandbox.

    Args:
        policy (Policy): The validated policy to save.
        file_name (str): The file stem the policy belongs to.
        config_folder (Path | None): Where to save; defaults to the
            sandbox config folder of the current user.

    Returns:
        Path: The saved TOML file.

    Raises:
        PolicyError: If the saved file does not load back identical.
        OSError: If the file cannot be written.
    """
    folder = config_folder or SANDBOX_CONFIG_FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{Path(file_name).stem}.toml"
    staging = folder / f".{Path(file_name).stem}.toml.staging"
    staging.write_text(policy_to_toml(policy))

    try:
        reloaded = load_policy(staging)
        if reloaded != policy or policy_to_toml(reloaded) != policy_to_toml(policy):
            raise PolicyError(f"policy {path.name} did not load back identical")
    except PolicyError:
        staging.unlink(missing_ok=True)
        raise
    return Path(staging.replace(path))
