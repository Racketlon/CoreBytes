"""
Windows Sandboxie Box Module

Finds the Sandboxie installation, prepares the project's box and builds
the Start.exe command lines the engine uses to run, watch, kill and
clean up after a sample.

The box is the Windows answer to the Linux sandbox's namespace layers:
it gives the sample a private view of the machine, and it redirects
every write into the box copy folder instead of the real profile - so
the "virtual disk with virtual user" request is satisfied by the box
itself, without a second VM disk.

Every command built here uses a documented Start.exe switch (see the
Sandboxie "Start Command Line" page): /box, /silent, /wait, /terminate,
/reload, /listpids, delete_sandbox_silent. Nothing depends on the
SandMan GUI being open.
"""

import getpass
import hashlib
import re
import subprocess
from pathlib import Path, PureWindowsPath

from corebytes.config.configs import (
    SANDBOXIE_CLOSED_PROFILE_PATHS,
    SANDBOXIE_COPY_ROOT_CANDIDATES,
    SANDBOX_HONEYPOT_CONTENT,
    SANDBOX_HONEYPOT_FILES,
    START_EXE_CANDIDATES,
    INI_CANDIDATES,
    CONFIG_FOLDER_CANDIDATES,
)
from corebytes.config.constants import BOX_PREFIX, BOX_NAME_MAX
from corebytes.sandbox.windows.hidden import hidden_kwargs

# NetworkAccess is the Plus rule-engine line (see the "NetworkAccess"
# doc page): this rule blocks every outbound connect for every boxed
# process. The wall runs per policy; the monitor still fires its own
# connect row when the policy asked for host access.
BOX_OFFLINE_LINE = "NetworkAccess=*,Block"

# Sandboxie enforces a NetworkAccess block in user mode (hooking WinSock)
# unless the WFP network driver is switched on; a sample that reaches the
# network through a direct syscall steps around the user-mode hook, so the
# offline wall only truly holds with WFP kernel enforcement (finding #25).
# NetworkEnableWFP is a GLOBAL ([GlobalSettings]) switch, default n: with it,
# NetworkAccess=*,Block is enforced in the kernel for every boxed process.
# CoreBytes turns it on whenever it raises an offline wall, and fails closed
# (forces the value to y, never trusting a stale or user-disabled setting).
# It is driver-level: the running Sandboxie service must have loaded with it,
# so CoreBytes writes it at box setup and the installer seeds it - a freshly
# added line takes effect once the driver reloads it.
GLOBAL_SECTION = "GlobalSettings"
BOX_WFP_SETTING = "NetworkEnableWFP"
BOX_WFP_GLOBAL_LINE = "NetworkEnableWFP=y"

# Settings written once into a *new* box section. Enabled=y
# must lead every section: the driver's Conf_IsBoxEnabled treats a
# section without it as an unenabled box and Start.exe then fails the
# launch with "Invalid box name parameter" (see its MSG_3204 path).
# AutoDelete follows from the policy's home_mode and is added per
# section.
_BOX_BASE_SETTINGS = ("Enabled=y",)

# Dropping admin rights from the boxed sample (DropAdminRights=y) once
# wedged the launcher: on the benchmark Windows build (26200, 25H2) with an
# earlier Sandboxie the boxed-process spawn hung inside the launcher
# handshake whenever the line was set (fresh-reboot Sysmon cross-check:
# cbt1..cbt12 settings bisect - every DA box froze the launch, every non-DA
# box started its sample). That wedge is gone on the shipped Sandboxie-Plus
# 1.19.1: a boxed launch with DropAdminRights=y completes (verified live on
# the FlareVM lab guest). So admin-drop is now a PER-POLICY field
# (Policy.drop_admin), on by default for detonate and off for app/browser,
# threaded into ensure_box. This constant is only the fallback default for a
# caller that passes no policy value; the policy carries the real choice.
# The confinement never depended on it: the box virtualizes every write and
# AutoDelete throws the remnants away - what the sample loses is its in-box
# admin token, not the wall.
DROP_ADMIN_RIGHTS = False

# /listpids never means "the sample" on this build: every running box
# carries a services cluster that lives as long as the box - the RPC
# proxy and the DCOM launcher spawn with the first boxed process and
# stay resident until /terminate, and Start.exe keeps bridge processes
# in the box while a launch is in flight (prodwatch on the benchmark
# VM showed exactly these three image families plus a stale pid in
# every ongoing tick). The "box is empty again" oracle therefore
# filters by image name: only pid entries whose process image is not
# bookkeeping count as the sample itself.
#
# The match is on the exact image basename (the launcher) and the
# "Sandboxie*" service prefix - NOT a substring anywhere in the name.
# A substring test treated a sample named "restart.exe" or
# "sandboxie_report.exe" as infrastructure, so it vanished from the
# sample-only list and the box read "empty" while the sample was still
# running - the run ended early and unwatched (finding #8). (A sample
# named literally "start.exe", or "Sandboxie..." like the real services,
# is still invisible to the oracle - the documented naming contract - but
# that is a far smaller surface than any name merely containing them.)
SANDBOXIE_INFRA_EXACT = ("start.exe",)
SANDBOXIE_INFRA_PREFIXES = ("sandboxie",)

# tasklist, not Get-CimInstance: a native one-liner, no PowerShell
# bootstrap cost, and one call answers the whole pid-to-image map the
# filter needs for a tick.
_TASKLIST_HEADER = (r"tasklist", r"/fo:csv", r"/nh")


class SandboxieMissing(RuntimeError):
    """
    Sandboxie is not installed or its Start.exe is unreachable.
    """


def find_start_exe(candidates: tuple[Path, ...] = START_EXE_CANDIDATES) -> Path:
    """
    Locate the Sandboxie Start.exe on this host.

    Args:
        candidates (tuple[Path, ...]): Search list; tests pass their own
            so the lookup never depends on a real install.

    Returns:
        Path: The first existing Start.exe.

    Raises:
        SandboxieMissing: If none of the candidates exists - the caller
            turns this into an honest SandboxLaunchError.

    """
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SandboxieMissing(
        "Sandboxie not found (need Start.exe, searched "
        + ", ".join(str(path) for path in candidates[:2])
        + " ...)"
    )


def policy_fingerprint(policy_name: str) -> str:
    """
    Short stable identity of the full policy name, for box ownership.

    Args:
        policy_name (str): The untruncated policy name.

    Returns:
        str: A 12-character hex fingerprint.

    """
    return hashlib.sha256(policy_name.encode("utf-8")).hexdigest()[:12]


def box_name(policy_name: str) -> str:
    """
    Derive the Sandboxie box name from a policy name.

    The driver's Box_IsValidName admits only A-Z a-z 0-9 _, so every other
    character (hyphens, dots, spaces) becomes an underscore. The name is
    capped at BOX_NAME_MAX, so a digest of the *full* name is reserved as
    a suffix: without it, two policies sharing the first 22 characters
    would share one box, and the second run could rewrite the first run's
    network wall or terminate its processes.

    Args:
        policy_name (str): The policy name.

    Returns:
        str: A prefixed, section-name-safe, collision-resistant box name.

    """
    digest = policy_fingerprint(policy_name)[:8]
    budget = BOX_NAME_MAX - len(BOX_PREFIX) - len(digest) - 1
    safe = re.sub(r"[^A-Za-z0-9_]", "_", policy_name)[:budget].rstrip("_")
    return f"{BOX_PREFIX}{safe}_{digest}"


def boxed_image_paths(sample_path: str, box_name: str) -> tuple[str, ...]:
    """
    Paths under which Sysmon may report the boxed sample's image.

    Sandboxie copies an executable into the box's file tree before the
    process starts, so the kernel maps the image from the copy: Sysmon
    reports C:\\Sandbox\\<user>\\<box>\\Drive\\<drive>\\<original path>
    while the trace tail's ancestry filter is seeded with the launch
    path. Without the boxed spelling in the tree the sample's own
    process-create fails the membership test and the whole run stays
    invisible to the trace - children never grow the tree because
    their parent chain dead-ends on the sample.

    Args:
        sample_path (str): The launch path of the sample.
        box_name (str): The box name (see box_name).

    Returns:
        tuple[str, ...]: Lowercase image path spellings to admit into
            the ancestry tree; empty for non-drive-letter paths (UNC),
            where the copy location is not derivable this way.

    """
    parsed = PureWindowsPath(sample_path)
    if len(parsed.drive) != 2 or parsed.drive[1] != ":":
        return ()
    drive = parsed.drive[0]
    rest = str(parsed)[len(parsed.drive) :].lstrip("\\")
    # One seed per copy-root candidate. Sandboxie's box lives under
    # C:\Sandbox on most hosts but D:\Sandbox (or another candidate) when
    # the box drive differs; a single hardcoded C:\Sandbox seed silently
    # missed a box on another volume, leaving the sample's own
    # process-create to fail the ancestry test and the whole run invisible
    # (finding #9). Extra seeds are harmless - they only ever match the
    # real boxed image path. Joined by hand with backslashes: pathlib would
    # use the host platform's separator, and the seed must spell the
    # Windows path exactly like the kernel reports it.
    user = getpass.getuser()
    seeds = tuple(
        rf"{root}\{user}\{box_name}\Drive\{drive}\{rest}".lower()
        for root in SANDBOXIE_COPY_ROOT_CANDIDATES
    )
    return seeds


def find_config_folder(install_folder: Path | None = None) -> Path:
    """
    Return the folder that holds Sandboxie.ini.

    The configured install folder is probed first (env override wins),
    then the known fixed install-mode locations.

    Args:
        install_folder (Path | None): Folder to inspect exclusively,
            ignoring the fixed candidates.

    Returns:
        Path: The first candidate folder holding Sandboxie.ini or
            Sandboxie-Plus.ini.

    Raises:
        SandboxieMissing: If no candidate carries a config.

    """
    folders = (
        (Path(install_folder),)
        if install_folder is not None
        else CONFIG_FOLDER_CANDIDATES
    )
    for folder in folders:
        if any((folder / name).is_file() for name in INI_CANDIDATES):
            return folder
    raise SandboxieMissing(
        "Sandboxie.ini not found in: " + ", ".join(str(f) for f in folders)
    )


def _closed_path_blocks_sample(closed: Path, sample_parent: Path | None) -> bool:
    """
    True when closing ``closed`` would stop the sample from running.

    Summary:
        Sandboxie refuses to EXECUTE a binary whose path lies at or under a
        ``ClosedFilePath``, even when a ``ReadFilePath`` grant re-opens a
        subfolder (observed as access-denied / code 5 on the lab guest). So a
        ``ClosedFilePath`` that equals the sample's own folder, or any ancestor
        of it, would also block the box launcher (which is staged beside the
        sample) and the sample itself from ever starting - the detonation then
        never launches. Such a folder must therefore be left open; the sample's
        parent is instead re-opened read-only with ``ReadFilePath``, which still
        blocks writes there. This is the guard that keeps a sample located under
        a protected tree (e.g. ``C:\\Program Files\\...`` or a subfolder of the
        user's Downloads) runnable.

    Args:
        closed (Path): A folder about to be added as a ``ClosedFilePath``.
        sample_parent (Path | None): The sample's own parent folder, or None
            when no sample path is known (nothing to protect against).

    Returns:
        bool: True when ``sample_parent`` is ``closed`` or lives under it, so
        ``closed`` must NOT be closed; False otherwise.

    """
    if sample_parent is None:
        return False
    # PureWindowsPath comparison is case-insensitive and never touches the
    # filesystem, so it is correct for the Windows paths this box config holds
    # (and testable off Windows). is_relative_to is True for the equal case too.
    try:
        closed_pure = PureWindowsPath(str(closed))
        parent_pure = PureWindowsPath(str(sample_parent))
    except (TypeError, ValueError):
        return False
    return parent_pure.is_relative_to(closed_pure)


def ensure_box(
    name: str,
    offline: bool,
    auto_delete: bool,
    start_exe: Path | None = None,
    intent: str | None = None,
    sample_path: Path | None = None,
    drop_admin: bool = DROP_ADMIN_RIGHTS,
) -> bool:
    """
    Make sure the box section exists in Sandboxie.ini.

    The section is appended once (a comment marks the CoreBytes part of
    the ini, so a user reading Sandboxie.ini sees who owns the box) and
    the driver reloads its configuration afterwards. An existing box is
    left untouched on purpose: a user may have hardened it in SandMan,
    and overwriting user settings is how trust dies. The exceptions are
    the CoreBytes repairs: a section missing Enabled=y is a dead box
    the driver's Conf_IsBoxEnabled rejects at every launch ("Invalid
    box name parameter"), exactly that Enabled line is inserted; and a
    section still carrying DropAdminRights=y loses that line, whose
    settings value bricks the boxed-process spawn on the benchmark
    Windows build (see DROP_ADMIN_RIGHTS for the who/when).

    Args:
        name (str): The box name (see box_name).
        offline (bool): True adds the NetworkAccess block line to a
            new section; an offline *default* would silently break a
            network-granting policy later, which is why the line only
            enters sections CoreBytes creates.
        auto_delete (bool): True adds AutoDelete (disposable box) - the
           /tmpfs-style policy; False for persistent box contents.
        start_exe (Path | None): The Start.exe to trigger /reload with;
            resolved from the install search when None.
        intent (str | None): detonate closes the user-profile folders;
            app and browser keep the normal box view.
        sample_path (Path | None): Folder of the launched sample, left
            open so a detonate run can still execute it.
        drop_admin (bool): True writes DropAdminRights=y into the box so
            the boxed sample loses its admin token (the detonate default,
            once proven safe on the running build). False strips the line
            on repair. The value is the policy's, not a global - a
            network-granting app policy and a detonate policy can differ.

    Returns:
        bool: True when the box needed creating (and got /reload'd),
            False when it already existed (a missing Enabled=y repair
            reloads too, but creation is what the flag describes).

    Raises:
        SandboxieMissing: If Sandboxie.ini cannot be located.

    """
    ini = _locate_config()
    text = _read_config_text(ini)
    _had_section = _has_section(text, name)
    patched = False
    if _had_section:
        if not _section_has_enabled(text, name):
            # Legacy section (pre-Enabled=y CoreBytes box or hand
            # edit): patch the Enabled line in so the driver sees the
            # box again.
            text = _insert_enabled(text, name)
            patched = True
        if not drop_admin and _section_has_line(text, name, "DropAdminRights"):
            # The launch-bricking line on the benchmark build: strip
            # it out of a CoreBytes-named box and /reload so the
            # sample can start again. Only when this policy does NOT ask
            # to drop admin - a detonate policy that does keeps the line.
            text = _remove_section_line(text, name, "DropAdminRights")
            patched = True
        elif drop_admin and not _section_has_line(text, name, "DropAdminRights"):
            # This policy wants the boxed sample stripped of its admin
            # token (detonate); a reused box from a non-dropping run must
            # gain the line. CoreBytes owns the section, so the repair is
            # safe in both directions, like the network wall below.
            text = _insert_section_line(text, name, "DropAdminRights=y")
            patched = True
        # Network wall repair: the wall tracks the current policy, not
        # the section's history. A box from an earlier run must not
        # stay open when this policy blocks the network - and must not
        # keep a stale wall when this policy grants network. CoreBytes
        # owns the section, so both directions are safe to repair.
        if offline and not _section_has_line(text, name, "NetworkAccess"):
            text = _insert_section_line(text, name, BOX_OFFLINE_LINE)
            patched = True
        elif not offline and _section_has_line(text, name, "NetworkAccess"):
            text = _remove_section_line(text, name, "NetworkAccess")
            patched = True
        # Sample grant repair: the box is reused across runs, but the sample
        # path changes (new file, different folder). A stale OpenFilePath left
        # from an earlier sample makes the new sample unreadable -> the box
        # refuses the launch with exit -1. Keep exactly one grant, refreshed
        # to this run's sample file.
        if sample_path is not None:
            wanted = f"ReadFilePath={Path(sample_path).resolve().parent}"
            span = _section_span(text, name)
            if span is not None:
                start, end = span
                body = text[start:end]
                current = [
                    ln
                    for ln in body.splitlines()
                    if ln.startswith(("OpenFilePath=", "ReadFilePath="))
                ]
                if current != [wanted]:
                    for line in current:
                        body = body.replace(line + "\n", "")
                    body = body.rstrip("\n") + "\n" + wanted + "\n"
                    patched = True
                # A stale ClosedFilePath at OR ABOVE the current sample's parent
                # collides with ReadFilePath and makes Sandboxie refuse the
                # launch ("Access is denied", code 5) - it cannot execute a
                # binary under a ClosedFilePath even with the read grant. Strip
                # every such line on repair, not only one that exactly equals the
                # parent: a box created for a sample elsewhere - or before this
                # guard existed - must still launch a sample that lives under a
                # closed tree (e.g. a browser in C:\Program Files, whose box kept
                # ClosedFilePath=C:\Program Files from the hardening set). A
                # closure that does not sit above this sample is left intact.
                parent = Path(sample_path).resolve().parent
                for line in list(body.splitlines()):
                    if not line.startswith("ClosedFilePath="):
                        continue
                    closed = Path(line.split("=", 1)[1])
                    if _closed_path_blocks_sample(closed, parent):
                        body = body.replace(line + "\n", "")
                        patched = True
                if patched:
                    text = text[:start] + body + text[end:]
        if offline:
            # The offline wall is only kernel-enforced with WFP on; ensure
            # the global switch even when the box section already existed,
            # so a reused box does not run with a bypassable user-mode block.
            wfp_text = _ensure_global_wfp(text)
            if wfp_text != text:
                text = wfp_text
                patched = True
        if not patched:
            return False
    else:
        lines = [f"[{name}]", *_BOX_BASE_SETTINGS]
        if drop_admin:
            lines.append("DropAdminRights=y")
        if offline:
            lines.append(BOX_OFFLINE_LINE)
        if auto_delete:
            lines.append("AutoDelete=y")
        if intent == "detonate":
            # Close the user's data folders (including Downloads) so a sample
            # cannot encrypt real files. Sandboxie cannot EXECUTE a binary
            # under a ClosedFilePath, so the sample's parent is re-opened
            # READ-ONLY with ReadFilePath - the binary loads, but the folder
            # stays non-writable. Do NOT close the whole profile: Sandboxie
            # then denies execution of any sample in it (code 5), even with a
            # read grant. Verified in the VM.
            home = Path.home()
            parent = (
                Path(sample_path).resolve().parent if sample_path is not None else None
            )
            for relative in SANDBOXIE_CLOSED_PROFILE_PATHS:
                folder = home / relative
                # Never close the sample's own folder or an ancestor of it:
                # Sandboxie refuses to execute a binary at or under a
                # ClosedFilePath even with a read grant, so closing one would
                # stop the sample (and the box launcher beside it) from ever
                # running. ReadFilePath on the parent (added below) still makes
                # that folder read-only. The ancestor test matters for a sample
                # in a SUBFOLDER of a closed path (e.g. Downloads\x\s.exe): an
                # exact-match-only guard would wrongly close Downloads and the
                # detonation would never launch.
                if _closed_path_blocks_sample(folder, parent):
                    continue
                lines.append(f"ClosedFilePath={folder}")
            # Extra hardening: non-profile system locations. Same guard - a
            # sample legitimately living under one of these (e.g. a browser in
            # C:\Program Files) must stay executable, so an ancestor of the
            # sample is left open and its parent is re-opened read-only below.
            # Without this guard the box closed C:\Program Files, Sandboxie
            # denied executing the launcher staged beside such a sample, and the
            # detonation launched nothing at all (only the Sandboxie services
            # ever appeared in the box).
            for extra in (
                "C:\\ProgramData",
                "C:\\Program Files",
                "C:\\Program Files (x86)",
            ):
                if _closed_path_blocks_sample(Path(extra), parent):
                    continue
                lines.append(f"ClosedFilePath={extra}")
            if sample_path is not None:
                lines.append(f"ReadFilePath={parent}")
        header = ["; === CoreBytes managed box ==="]
        text = text.rstrip() + "\n\n" + "\n".join([*header, *lines]) + "\n"
        if offline:
            # A new offline box also needs the global WFP switch, or its
            # NetworkAccess block is only a user-mode hook a sample can skip.
            text = _ensure_global_wfp(text)
    # The write is atomic (staging file + rename on the same volume):
    # a crash or kill mid-write must never truncate Sandboxie.ini - the
    # file is the whole Sandboxie configuration, and a truncated copy
    # would take every user box down with it, not just CoreBytes'.
    staging = ini.with_name(ini.name + ".corebytes-staging")
    staging.write_text(text, encoding="utf-8")
    staging.replace(ini)
    # The driver only re-reads Sandboxie.ini on request: /reload is the
    # documented way to pick up a new section without a driver restart.
    subprocess.run(
        [str(start_exe or find_start_exe()), "/reload"],
        check=False,
        timeout=10,
        **hidden_kwargs(),
    )
    # True is reserved for real creations; a legacy Enabled=y patch is
    # bookkeeping, not box creation.
    return _had_section is False


def plant_honeypots(
    name: str, copy_roots: tuple[Path, ...] | None = None
) -> list[Path]:
    """
    Plant the honeypot decoys inside the box's copy folder.

    The decoy detector (monitoring.windows) matches Sysmon file events
    on the decoy basenames, but on Windows nothing else created the
    decoys - on Linux the filesystem module bind mounts them into the
    ephemeral home. Here they are planted where the box's virtual user
    profile lives: the box copy folder maps the profile to
    user\\current\\<profile path>, so a decoy written to
    C:\\Sandbox\\<user>\\<box>\\user\\current\\Documents\\<decoy>
    appears inside the box at Documents\\<decoy> while the host profile
    never sees it. The write happens before the Sysmon tail's bookmark,
    and the tail only admits the sample's own process tree, so the
    planting can never trip the decoy detector on itself.

    The planting is best-effort by contract: a missing or relocated
    copy root leaves the box without decoys (the detector then simply
    cannot fire) and never fails a run. The box delete sweeps the
    planted files away together with every other box artifact.

    Args:
        name (str): The box name (see box_name).
        copy_roots (tuple[Path, ...] | None): Roots to probe, defaults
            to configs.SANDBOXIE_COPY_ROOT_CANDIDATES (tests inject a
            temporary folder here).

    Returns:
        list[Path]: The planted decoy paths (host spelling, inside the
            box copy folder), possibly empty when no root was usable.

    """
    planted: list[Path] = []
    for root in copy_roots or SANDBOXIE_COPY_ROOT_CANDIDATES:
        profile_root = root / getpass.getuser() / name / "user" / "current"
        try:
            for relative in SANDBOX_HONEYPOT_FILES:
                target = profile_root / Path(relative)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(SANDBOX_HONEYPOT_CONTENT, encoding="utf-8")
                planted.append(target)
            return planted
        except OSError:
            # Root not writable (drive missing, permission) - the next
            # candidate root is tried; planted files from a partial
            # failure stay (they are box content, harmless).
            planted.clear()
            continue
    return []


def build_start_command(
    start_exe: Path,
    box: str,
    launcher: Path,
    binary: str,
    argv: list[str],
    env_args: list[str],
) -> list[str]:
    """
    Build the full command that launches the sample in the box.

    The box target is the minimal-environment launcher, not the sample
    directly. Sandboxie rebuilds a *directly* launched process's
    environment from the registry (HKLM/HKCU\\Environment), which on an
    analyst's host names the analyst (PATH tool dirs, OneDrive, ...); the
    launcher is launched instead, Sandboxie rebuilds *its* environment
    (which it discards), and it re-execs the sample with only the
    identity-free env_args CoreBytes passes (see spawn_env and
    WINDOWS_BOX_LAUNCHER_NAME). The ``--`` separates the launcher's own
    ``--set`` arguments from the sample path and its argv, so a sample
    argument can never be read as a launcher option.

    Start.exe, not a cmd wrapper, is the launching program: cmd quoting
    plus a sample-output redirection deadlocks the sandboxed console
    plumbing, and a cmd intermediary cannot even spawn the sample in a
    ClosedFilePath-hardened detonate box (verified) - a compiled launcher
    can. The redirected stdout handle comes from the caller via Popen;
    Start.exe is a GUI application, so its own stdout is whatever the
    boxed program bridges through the console - the sample's output is
    never evidence and is presented to the user exactly like Linux does.

    There is deliberately no /wait: 5.74.0's /wait completion signal
    wedges for every launch after the first on the benchmark Windows
    build (the boxed process then never even starts, while the very
    same launch without /wait works every time). The sandbox's own
    watch loop replaces the wait oracle with /listpids (the run is
    over when the box is empty) - see sandbox._run_watched for the
    why-and-how; the launch call itself only has to return.

    Args:
        start_exe (Path): The Start.exe to launch.
        box (str): The box name (/box:NAME).
        launcher (Path): The box launcher copied beside the sample (the
            box target; must sit in the sample's ReadFilePath'd folder).
        binary (str): The absolute path of the sample.
        argv (list[str]): Arguments passed through to the sample.
        env_args (list[str]): The launcher's ``--set NAME=VALUE`` pairs
            (spawn_env.launcher_env_args), spliced before ``--``.

    Returns:
        list[str]: The spawning command, ready for Popen on Windows.

    """
    return [
        str(start_exe),
        f"/box:{box}",
        "/silent",
        str(launcher),
        *env_args,
        "--",
        binary,
        *argv,
    ]


def terminate_box(box: str, start_exe: Path | None = None) -> None:
    """
    Kill every process in the box (the Windows process-group kill).

    The request walks through SbieSvc like the documentation describes;
    this is the analog of the Linux SIGTERM/SIGKILL escalation and is
    used both by the monitor's stop decision and the wall-clock timeout.

    Args:
        box (str): The box name whose processes must die.
        start_exe (Path | None): Start.exe path; resolved when None.

    """
    try:
        subprocess.run(
            [str(start_exe or find_start_exe()), f"/box:{box}", "/terminate"],
            check=False,
            timeout=10,
            **hidden_kwargs(),
        )
    except (OSError, SandboxieMissing, subprocess.TimeoutExpired):
        # A failed kill must not stop the run bookkeeping: the wrapper
        # still reports its exit code; a hung box is a VM problem.
        pass


def list_box_pids(
    box: str, start_exe: Path | None = None, sample_only: bool = False
) -> list[int]:
    """
    List the process ids that are alive in a box right now.

    Used by the launch-failure detector: when Start.exe could not start
    the sample, no pid ever appears even though /wait returned.

    With sample_only the list is filtered down to the sample's own
    processes: Sandboxie's per-box services cluster (see SANDBOXIE_INFRA
    _IMAGES) stays resident for the lifetime of the box, so an
    unfiltered list can never read as empty and the "the run is over"
    oracle would never fire. The mapping of pid to image comes from one
    whole-host tasklist call per tick; pids the map does not know (the
    process died in between) drop out of the sample list as well, which
    also heals /listpids' own tendency to keep already-dead pids.

    Args:
        box (str): The box name whose processes must be listed.
        start_exe (Path | None): Start.exe path; resolved when None.
        sample_only (bool): True strips the Sandboxie infrastructure
            and already-dead pids, leaving the sample's own tree.

    Returns:
        list[int]: Pids without the leading count line, [] on failure.

    """
    try:
        completed = subprocess.run(
            [str(start_exe or find_start_exe()), f"/box:{box}", "/listpids"],
            capture_output=True,
            check=False,
            timeout=10,
            **hidden_kwargs(),
        )
    except (OSError, SandboxieMissing, subprocess.TimeoutExpired):
        return []
    numbers = re.findall(r"\d+", completed.stdout.decode(errors="replace"))
    if not numbers:
        return []
    # The output is "count, pid, pid, ...": dropping the first line
    # trusts the documented format exactly.
    pids = [int(value) for value in numbers[1:]]
    if not sample_only or not pids:
        return pids
    images = _pid_images()
    if images is None:
        # No image evidence available: the unfiltered list is the only
        # honest answer (a stuck box then reads stuck, never a false
        # "finished").
        return pids
    filtered = []
    for pid in pids:
        image = images.get(pid)
        if image is None:
            # /listpids regularly lists pids that are already gone; a
            # pid with no live image cannot be the sample either way.
            continue
        if image in SANDBOXIE_INFRA_EXACT or image.startswith(SANDBOXIE_INFRA_PREFIXES):
            continue
        filtered.append(pid)
    return filtered


def _pid_images() -> dict[int, str] | None:
    """
    Map every live pid on the host to its lowercased image name.


    Returns:
        dict[int,str] | None: A pid keyed name map, or None when the
            tasklist call could not answer - the caller must then show
            the unfiltered pid list rather than guess.

    """
    try:
        completed = subprocess.run(
            _TASKLIST_HEADER,
            capture_output=True,
            check=False,
            timeout=10,
            **hidden_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = completed.stdout.decode(errors="replace")
    pairs = re.findall(r'"([^"]+)","(\d+)"', text)
    if not pairs and text.strip():
        # A csv the parser does not understand: without a parse we
        # cannot truthfully claim "sample only".
        return None
    return {int(pid): name.lower() for name, pid in pairs}


def delete_box_contents(box: str, start_exe: Path | None = None) -> None:
    """
    Delete the box copy folder - the Windows 'tmpfs home is thrown away'.

    Called after each run whose policy home_mode is "tmpfs", so one
    detonation never leaves ransomware droppings for the next run to
    trip over, and the next sample starts from a virgin box like the
    fresh tmpfs mount does on Linux.

    Args:
        box (str): The box name whose contents must go.
        start_exe (Path | None): Start.exe path; resolved when None.

    """
    try:
        subprocess.run(
            [
                str(start_exe or find_start_exe()),
                f"/box:{box}",
                "delete_sandbox_silent",
            ],
            check=False,
            timeout=30,
            **hidden_kwargs(),
        )
    except (OSError, SandboxieMissing, subprocess.TimeoutExpired):
        pass


def _locate_config() -> Path:
    """
    Resolve the Sandboxie.ini file inside the located config folder.

    The folder search goes through find_config_folder (the seam tests
    patch); the file is the first of INI_CANDIDATES present there.

    Returns:
        Path: The first existing INI_CANDIDATES file in the folder.

    Raises:
        SandboxieMissing: If no config file exists there.

    """
    folder = find_config_folder()
    for name in INI_CANDIDATES:
        candidate = folder / name
        if candidate.is_file():
            return candidate
    raise SandboxieMissing(f"Sandboxie.ini not found in {folder}")


def _read_config_text(ini: Path) -> str:
    """
    Read Sandboxie.ini as text, honouring its byte-order mark.

    Sandboxie-Plus writes Sandboxie.ini as UTF-16 (with a BOM) on a fresh
    install, while CoreBytes normalises it to UTF-8 on write. Reading a
    UTF-16 file as UTF-8 silently corrupts every character - the NUL high
    bytes survive as embedded NULs - and writing that back produced a file
    the driver rejects at the next /reload with
    "SBIE1405 Configuration file error ... syntax error" (reported by a user
    who installed Sandboxie-Plus fresh and ran CoreBytes before the MSI's
    dependency normaliser had touched the ini). Detect the BOM and decode
    accordingly so an existing config of any common encoding round-trips into
    a clean UTF-8 file; the UTF-8 (no BOM) write that follows normalises the
    whole file, exactly as the installer's setup-dependencies.ps1 does.

    Args:
        ini (Path): The Sandboxie.ini to read.

    Returns:
        str: The decoded configuration text, byte-order mark stripped.

    """
    raw = ini.read_bytes()
    # A UTF-16 BOM (LE FF FE or BE FE FF): let Python pick the endianness from
    # the BOM and strip it. errors="replace" keeps a damaged byte from ever
    # raising here - a box must still be repairable on a slightly corrupt ini.
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    # A UTF-8 BOM: drop it so it cannot land mid-document on rewrite.
    if raw[:3] == b"\xef\xbb\xbf":
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _has_section(text: str, name: str) -> bool:
    """
    Check whether a Sandboxie.ini text already carries a box section.

    Args:
        text (str): The ini text.
        name (str): The section name without brackets.

    Returns:
        bool: True when "[name]" exists as its own line.

    """
    pattern = re.compile(rf"(?m)^\[{re.escape(name)}\]\s*$")
    return pattern.search(text) is not None


def _section_span(text: str, name: str) -> tuple[int, int] | None:
    """
    Find the character span of a section's body in the ini text.

    Args:
        text (str): The ini text.
        name (str): The section name without brackets.

    Returns:
        tuple[int, int] | None: Start (right behind the header line) and
            end (before the next "[..." line or the text end) offsets,
            None when the section does not exist.

    """
    header = re.compile(rf"(?m)^\[{re.escape(name)}\][ \t]*$").search(text)
    if header is None:
        return None
    following = re.compile(r"(?m)^\[").search(text, header.end())
    end = following.start() if following else len(text)
    return header.end(), end


def _section_has_enabled(text: str, name: str) -> bool:
    """
    Check whether a box section carries any Enabled setting.

    Args:
        text (str): The ini text.
        name (str): The section name without brackets.

    Returns:
        bool: True when an Enabled= line sits inside the section body.

    """
    span = _section_span(text, name)
    if span is None:
        return False
    body = text[span[0] : span[1]]
    return re.search(r"(?mi)^Enabled[ \t]*=", body) is not None


def _insert_section_line(text: str, name: str, line: str) -> str:
    """
    Insert one raw setting line under a box section's header.

    Order does not matter to Conf_Get, but first is the documented
    convention and leaves the user's lines untouched beneath it.

    Args:
        text (str): The ini text.
        name (str): The section name without brackets.
        line (str): The complete setting line to insert.

    Returns:
        str: The ini text with the line added.

    """
    span = _section_span(text, name)
    if span is None:
        return text
    return text[: span[0]] + f"\n{line}" + text[span[0] :]


def _ensure_global_wfp(text: str) -> str:
    """
    Force [GlobalSettings] to switch on WFP kernel network enforcement.

    An offline wall that is not WFP-enforced is bypassable (finding #25),
    so CoreBytes does not leave the value to a stale or user-disabled
    setting: any existing NetworkEnableWFP line is replaced with the y
    value, and the global section is created if absent. Fail-closed.

    Args:
        text (str): The ini text.

    Returns:
        str: The ini text with [GlobalSettings] NetworkEnableWFP=y present.

    """
    if _has_section(text, GLOBAL_SECTION):
        # Drop any prior value (possibly =n) before inserting the y value,
        # so the kernel wall is on regardless of what was there before.
        if _section_has_line(text, GLOBAL_SECTION, BOX_WFP_SETTING):
            text = _remove_section_line(text, GLOBAL_SECTION, BOX_WFP_SETTING)
        return _insert_section_line(text, GLOBAL_SECTION, BOX_WFP_GLOBAL_LINE)
    # No global section yet: Sandboxie reads it anywhere, but the top is the
    # documented convention and keeps it above the box sections.
    return f"[{GLOBAL_SECTION}]\n{BOX_WFP_GLOBAL_LINE}\n\n" + text


def _insert_enabled(text: str, name: str) -> str:
    """
    Insert Enabled=y as the first line under a box section's header.

    Order does not matter to Conf_Get, but first is the documented
    convention and leaves the user's lines untouched beneath it.

    Args:
        text (str): The ini text.
        name (str): The section name without brackets.

    Returns:
        str: The ini text with the Enabled line added.

    """
    return _insert_section_line(text, name, "Enabled=y")


def _section_has_line(text: str, name: str, setting: str) -> bool:
    """
    Check whether a box section carries any value of one setting.

    Args:
        text (str): The ini text.
        name (str): The section name without brackets.
        setting (str): The setting name to look for (case-insensitive).

    Returns:
        bool: True when a "setting=" line sits inside the section body.

    """
    span = _section_span(text, name)
    if span is None:
        return False
    body = text[span[0] : span[1]]
    pattern = re.compile(rf"(?mi)^{re.escape(setting)}[ \t]*=")
    return pattern.search(body) is not None


def _remove_section_line(text: str, name: str, setting: str) -> str:
    """
    Remove every value line of one setting from a box section.

    Args:
        text (str): The ini text.
        name (str): The section name without brackets.
        setting (str): The setting name whose lines must go.

    Returns:
        str: The ini text with the setting's lines dropped.

    """
    span = _section_span(text, name)
    if span is None:
        return text
    body = text[span[0] : span[1]]
    pattern = re.compile(rf"(?mi)^{re.escape(setting)}[ \t]*=[^\n]*\r?\n?")
    return text[: span[0]] + pattern.sub("", body) + text[span[1] :]
