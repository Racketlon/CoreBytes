"""
Windows Sandbox Policy Module

A Windows policy describes everything one PE sample may do inside the
Sandboxie box: whether it gets host network access, whether the box
contents survive the run and how long it may run.

A policy is plain data, never code, so the CLI can show and edit it.
The engine translates it into Sandboxie box settings and a Sysmon tail.

Like on Linux, a policy knows three program classes, called an intent:

    detonate   an untrusted sample: run, watch, clean up the box
    app        a trusted offline tool: persistent box contents
    browser    a GUI program with host network access

The shared policy core (corebytes.sandbox.policy) owns the vocabulary,
the TOML skeleton and the load/save plumbing; this module adds only
what the box actually enforces: the Sandboxie network modes and the
box-name sanitation.
"""

import re
from dataclasses import dataclass
from pathlib import Path

from corebytes.config.configs import (
    POLICY_BROWSER_TIMEOUT,
    POLICY_DETONATE_TIMEOUT,
    POLICY_APP_TIMEOUT,
)

from corebytes.sandbox.policy import (
    INTENTS,
    SHARED_POLICY_KEYS,
    PolicyBase,
    PolicyError,
    _toml_string,
    companion_policy_path,
    is_policy_trusted,
    read_policy_toml,
    save_policy_staged,
)

# The network words are the same on both platforms by design: "none"
# installs the NetworkAccess=*,Block wall in the box, "host" leaves the
# sample on the host network. A shared vocabulary means a policy TOML
# reads the same in every panel and editor on either OS - only the
# mechanism behind the word differs (Linux: no network namespace;
# Windows: the Sandboxie wall).
#
# Detonation gets "none" by default, fail-closed: an untrusted sample
# must never get egress it was not explicitly granted. The live run
# proved detection survives the wall - the ScreenConnect dropper's DNS
# phone-home was caught (Sysmon event 22, blocked status 9701) while the
# wall was up. The trade-off is honest and documented: a blocked direct
# IP connect (no DNS) leaves no Sysmon network event for the signal
# table, so with the wall up the behavioral net catches the DNS row, the
# installer rows, the decoys - not every connect. Safety first: the
# sample never reaches its C2, even when that makes one detection row
# quieter.
NETWORK_MODES = ("none", "host")

# The keys a Windows policy TOML may carry: exactly the shared skeleton.
# The box is the mechanism for everything else (path grants, syscall
# filtering, resource caps), so a Windows policy has no extra keys.
POLICY_KEYS = SHARED_POLICY_KEYS


@dataclass
class Policy(PolicyBase):
    """
    One permission sheet for one Windows program.

    Attributes:
        name: Policy name, also used as the Sandboxie box name.
        intent: Program class, one of INTENTS.
        network: "none" puts the Sandboxie wall in front of the box
            (NetworkAccess=*,Block), "host" shares the host network.
            Detonate runs get "none" by default - see NETWORK_MODES for
            the fail-closed argument.
        home_mode: "tmpfs" deletes the box contents after the run -
            an untrusted detonate run leaves nothing behind; an
            app/browser run with "persistent" keeps configs and files
            across runs like on the host.
        trace: Run the Sysmon tail so every kernel event of the sample
            tree becomes visible across the evidence stream (and the
            monitor chain can act on it).
        timeout: Wall-clock cap in seconds, 0 means no cap.
        drop_admin: True strips the boxed sample's admin token
            (DropAdminRights=y). A detonate sample should not run with the
            analyst's elevation; app/browser policies leave it off so a
            normal tool keeps the rights it expects. It is a policy field,
            never a global, so one run's choice cannot leak into another.

    """

    network: str = "none"
    trace: bool = True
    drop_admin: bool = False

    def __post_init__(self) -> None:
        """
        Validate the platform fields, then the shared ones.

        The network vocabulary is one word set on both platforms
        ("none"/"host", see NETWORK_MODES), so it is checked here before
        chaining into the shared intent / home_mode / timeout validation.

        """
        if self.network not in NETWORK_MODES:
            raise PolicyError(
                f"network must be one of {NETWORK_MODES}, got {self.network!r}"
            )
        super().__post_init__()

    def expand(self) -> "Policy":
        """
        Return an equivalent copy of this policy.

        The Linux policy expands ~ paths in fs_read/fs_write here; the
        Windows box exposes the whole profile view through Sandboxie, so
        there are no path fields to expand. The method exists so the
        engine can call policy.expand() on either platform without a
        platform check.

        Returns:
            Policy: This policy itself, unchanged.

        """
        return self


def default_policy(intent: str = "detonate", name: str | None = None) -> Policy:
    """
    Build the built-in policy for one intent.

    The detonate intent is the tightest: the box contents are deleted
    after the run, the Sysmon trace stays on and the network wall is up
    (fail-closed - see NETWORK_MODES). The app intent keeps a persistent
    box so a normal tool is not reset between runs; the browser intent
    adds nothing on Windows that differs from app (Sandboxie already
    exposes the desktop).

    Args:
        intent (str): One of "detonate", "app" or "browser".
        name (str | None): Policy name, defaults to the intent name.

    Returns:
        Policy: The policy with the defaults for that intent.

    Raises:
        PolicyError: If the intent is unknown.

    """
    if intent == "detonate":
        return Policy(
            name=name or "detonate",
            intent="detonate",
            network="none",
            home_mode="tmpfs",
            trace=True,
            timeout=POLICY_DETONATE_TIMEOUT,
            # A detonated sample must not run with the analyst's admin token.
            # DropAdminRights=y once wedged the launcher on build 26200/25H2
            # (see box.DROP_ADMIN_RIGHTS); that wedge is gone on the shipped
            # Sandboxie-Plus 1.19.1 - a boxed launch with the line completes
            # (verified live on the FlareVM lab guest) - so detonate drops
            # admin by default. App/browser policies keep it off (default).
            drop_admin=True,
        )
    if intent == "app":
        return Policy(
            name=name or "app",
            intent="app",
            network="none",
            home_mode="persistent",
            trace=False,
            timeout=POLICY_APP_TIMEOUT,
        )
    if intent == "browser":
        return Policy(
            name=name or "browser",
            intent="browser",
            network="host",
            home_mode="persistent",
            trace=False,
            timeout=POLICY_BROWSER_TIMEOUT,
        )
    raise PolicyError(f"unknown intent {intent!r}, expected one of {INTENTS}")


def detonate_policy(file_path: Path) -> Policy:
    """
    Build a detonate policy named after the sample.

    The sample folder itself needs no fs grant on Windows: Sandboxie
    boxes see the host file system and redirect every write into the
    box copy folder, so the binary runs from where it lay. Only the
    box name distinguishes one sample's detonation from another's.

    Args:
        file_path (Path): The sample that will be run.

    Returns:
        Policy: A detonate policy for the sample.

    """
    sample = Path(file_path).resolve()
    # Only box-name-safe characters survive the name: Sandboxie box
    # names are ini section names, so "sample-evil.exe" with a dot or
    # space in the stem is cleaned to a plain section body.
    return Policy(
        name=_box_safe(f"sample-{sample.stem}"),
        intent="detonate",
        network="none",
        home_mode="tmpfs",
        trace=True,
        timeout=POLICY_DETONATE_TIMEOUT,
    )


def _box_safe(name: str) -> str:
    """
    Reduce a policy name to characters a Sandboxie box name accepts.

    Args:
        name (str): The intended policy name.

    Returns:
        str: The name with every character outside letters, digits and
            underscores replaced by "-", capped to a length that fits
            into an ini section name.

    """
    safe = re.sub(r"[^A-Za-z0-9_]", "-", name)
    return safe[:32]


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
    raw = read_policy_toml(path, POLICY_KEYS)

    return Policy(
        name=str(raw["name"]),
        intent=str(raw.get("intent", "detonate")),
        network=str(raw.get("network", "none")),
        home_mode=str(raw.get("home_mode", "tmpfs")),
        trace=bool(raw.get("trace", True)),
        timeout=int(raw.get("timeout", 30)),
    )


def describe(policy: Policy) -> dict[str, object]:
    """
    Return the key settings of a policy object, in the panel's words.

    The CLI policy panel reads the same keys on both platforms; the
    Windows values name what the box really does: the sample sees the
    host file system through the box view and every write lands in the
    box copy folder.

    Args:
        policy (Policy): The policy to describe.

    Returns:
        dict[str, object]: A short, readable policy summary.

    """
    return {
        "name": policy.name,
        "intent": policy.intent,
        "network": policy.network,
        "fs_read": "host file system (box view)",
        "timeout": policy.timeout,
    }


def policy_to_toml(policy: Policy) -> str:
    """
    Render a policy as the TOML text the CLI shows and saves.

    The layout mirrors the Linux renderer (header, one key per line,
    stable order) so a saved Windows policy and a saved Linux policy
    read side by side.

    Args:
        policy (Policy): The policy to render.

    Returns:
        str: TOML text describing this policy.

    """
    lines = [
        "# CoreBytes sandbox policy",
        "# Edit with:  corebytes --policy <file>",
        f"name = {_toml_string(policy.name)}",
        f"intent = {_toml_string(policy.intent)}",
        f"network = {_toml_string(policy.network)}",
        f"home_mode = {_toml_string(policy.home_mode)}",
        f"trace = {str(policy.trace).lower()}",
        f"timeout = {policy.timeout}",
        "",
    ]
    return "\n".join(lines)


def save_policy(
    policy: Policy,
    file_name: str,
    config_folder: Path | None = None,
) -> Path:
    """
    Write a policy to a TOML file in the policies folder and prove it
    loads back.

    The file is named after the file stem the pipeline looks up, the
    same convention as on Linux, so the --policy editor and the sandbox
    resolve against the same file. The staged round trip is shared
    machinery; only the renderer and loader are the Windows ones.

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
    return save_policy_staged(
        policy, file_name, config_folder, to_toml=policy_to_toml, load=load_policy
    )


def resolve_policy(file_path: Path, config_folder: Path | None = None) -> Policy:
    """
    Build the policy a specific file runs under.

    A companion TOML named after the file stem in the config folder
    wins (e.g. ``~/.corebytes/sandbox/sample-tool.toml``), so a
    trusted Windows helper can be granted exactly one intent and
    nothing else. Without a companion policy the sample gets the hard
    detonate default.

    Args:
        file_path (Path): The sample that will be run.
        config_folder (Path | None): Folder with saved policies; defaults
            to the sandbox config folder of the current user.

    Returns:
        Policy: The resolved, validated policy.

    Raises:
        PolicyError: If a companion TOML is invalid.

    """
    candidate = companion_policy_path(file_path, config_folder)
    if candidate is None:
        return detonate_policy(file_path)
    policy = load_policy(candidate)
    if not is_policy_trusted(file_path, config_folder):
        # Security boundary (§2.1/§2.8): without an explicit human
        # .trusted marker a sample must not pick its own confinement by
        # supplying a companion TOML. Fall back to the hard detonate
        # default. (Previously the Windows resolver applied the companion
        # verbatim - the "trusted marker written but not enforced" gap.)
        return detonate_policy(file_path)
    return policy
