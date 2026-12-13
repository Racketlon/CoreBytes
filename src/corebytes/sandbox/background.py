"""
Sandbox Background Module

Detached detonation for the CLI's --background flag. The analysis stages
(addressed later) stay in the foreground; only one piece detaches: the
run of the sample itself.

The CLI spawns this module as its own session leader (start_new_session,
piped stdin/stdout/stderr) that survives the terminal. It then mirrors a
foreground --log run without a terminal to print to: the live syscall
trace and the transcript stream into the sample's app folder
(background.log), and meta.json (meta_path) reports the state that
`corebytes ps` shows.

Lifecycle states in meta.json:

    starting   -> worker spawned, the sandbox run not started yet
    running    -> sandboxed sample active
    stopped    -> the output monitor killed the run (malicious behaviour)
    timedout   -> the policy timeout ended the run
    completed  -> clean exit (code 0)
    failed     -> non-zero exit
    lost      -> worker died without writing a final state (ps-recognised)

The meta identity is the sample file, like background.log: one app folder
holds one instance timeline. The policy name rides along in meta and in
the log header.
"""

import argparse
import csv
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from corebytes.config.configs import (
    SANDBOX_CONFIG_FOLDER,
    SANDBOX_INSTANCE_META_NAME,
)
from corebytes.config.constants import APPS_DIR, SIGNAL_NAME, TERMINAL_STATUSES
from corebytes.sandbox.windows.hidden import hidden_kwargs
from corebytes.sandbox.linux.filesystem import sandbox_home
from corebytes.sandbox.linux.policy import describe, resolve_policy
from corebytes.sandbox.linux.sandbox import (
    LinuxSandbox,
    SandboxLaunchError,
    SandboxResult,
)


def meta_path(sample_name: str) -> Path:
    """
    Return the registry file of one app's background instance.

    Args:
        sample_name (str): The sample file name, the app folder identity.

    Returns:
        Path: <apps>/<sample_name>/meta.json.

    """
    return sandbox_home(sample_name) / SANDBOX_INSTANCE_META_NAME


def app_folder(name: str, root: Path | None = None) -> Path | None:
    """
    Resolve a CLI-supplied instance name to a folder inside APPS_DIR.

    `corebytes --kill`, `--check` and `ps <name>` all accept a name from the
    command line. Without containment a name like `../../other` would point
    those commands at a meta.json outside the registry - for --kill that
    includes a PID to signal. Names are sample names, so the folder must be
    a direct child of APPS_DIR.

    Args:
        name (str): The app folder name from the CLI.
        root (Path | None): The registry root to contain against. Each
            caller passes its own APPS_DIR so tests can isolate it.

    Returns:
        Path | None: The contained folder, or None when the name escapes.

    """
    base = Path(root or APPS_DIR).resolve()
    candidate = (base / name).resolve()
    return candidate if candidate.parent == base else None


def is_corebytes_worker(pid: int) -> bool:
    """
    Check that a recorded PID really belongs to a CoreBytes worker.

    The registry file is writable by the user running CoreBytes, so a
    planted meta.json can name any PID. On Linux /proc tells us what that
    PID actually is; a worker cmdline contains either
    `corebytes.sandbox.background` (source run) or the frozen CoreBytes
    invocation that `_spawn_background` starts with the private
    `WORKER_ENV` variable set. Where /proc is unavailable (or on
    platforms without it) we cannot verify and return True - kill is
    still an explicit user action, not an automatic response to meta.

    Args:
        pid (int): The PID recorded in the instance meta.

    Returns:
        bool: False only when the process identity is readable and is not
            a CoreBytes worker.

    """
    if os.name != "posix":
        return True
    try:
        raw = Path(f"/proc/{int(pid)}/cmdline").read_bytes()
    except (OSError, ValueError):
        return True
    command = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").lower()
    return "corebytes" in command


def write_meta(path: Path, data: dict) -> None:
    """
    Write the instance meta file atomically.

    A plain write_text invites `corebytes ps` to read a half-written
    file; tmp plus replace keeps the registry consistent even when the
    worker dies mid-update.

    """
    tmp = path.with_suffix(".json.tmp")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


def pid_alive(pid: int | None) -> bool:
    """
    Check whether a process exists, without a race to reap it.

    Args:
        pid (int | None): The process id to probe, or None.

    Returns:
        bool: True when the process id is live.

    """
    if not pid:
        return False
    if os.name == "nt":
        # tasklist exits 0 even when /FI matched nothing ("INFO: No
        # tasks are running..."), so the return code cannot decide
        # liveness. Ask for CSV without a header and look for a row
        # whose PID column equals the requested pid.
        try:
            completed = subprocess.run(
                [
                    "tasklist",
                    "/FI",
                    f"PID eq {pid}",
                    "/FO",
                    "CSV",
                    "/NH",
                ],
                capture_output=True,
                text=True,
                **hidden_kwargs(),
            )
        except OSError:
            return False
        if completed.returncode != 0:
            return False
        for line in completed.stdout.splitlines():
            columns = next(csv.reader([line]))
            if len(columns) >= 2 and columns[1].strip() == str(pid):
                return True
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def status_of(result: SandboxResult) -> str:
    """
    Map a sandbox result to a meta lifecycle status.

    Args:
        result (SandboxResult): The outcome the engine returned.

    Returns:
        str: "stopped", "timedout", "completed" or "failed".

    """
    if result.stopped:
        return "stopped"
    if result.timed_out:
        return "timedout"
    return "completed" if result.exit_code == 0 else "failed"


def stop_reason(result: SandboxResult) -> str | None:
    """
    Extract the reason the output monitor gave for stopping the sample.

    The engine embeds the finding's reason in the captured output
    ([sandbox] signal: ...); metadata reports that line verbatim so ps
    can say why a sample died without reading the whole log.

    Args:
        result (SandboxResult): The outcome the engine returned.

    Returns:
        str | None: The monitor reason, or None for a normal run.

    """
    for line in result.output.splitlines():
        if line.startswith("[sandbox] signal: "):
            return line.removeprefix("[sandbox] signal: ").strip()
    return None


def exit_summary(exit_code: int | None) -> str | None:
    """
    Turn a signal-shaped exit code into a named reason line.

    A negative code is a group kill from this process, a code above 127
    is the shell convention for dying to a signal. Both carry the same
    information at different conveyor sites, so both map to "killed by
    15 (TERM)" style text for the ps table; plain exit codes stay None
    and are printed as-is.

    Args:
        exit_code (int | None): The code the engine reported.

    Returns:
        str | None: The human text for a signal death, else None.

    """
    if exit_code is None:
        return None
    number = -exit_code if exit_code < 0 else exit_code - 128
    if exit_code >= 0 and number <= 0:
        return None
    name = SIGNAL_NAME.get(abs(number))
    if name is None:
        return None
    action = "killed" if exit_code < 0 else "crashed"
    return f"{action} by signal {abs(number)} ({name})"


def load_instances(root: Path | None = None) -> list[tuple[str, dict]]:
    """
    Read every registry entry shared by the CLI `ps` table and the GUI tab.

    Args:
        root (Path | None): Registry root; defaults to ``APPS_DIR``.

    Returns:
        list[tuple[str, dict]]: (app folder name, meta) pairs, newest first.

    """
    base = Path(root or APPS_DIR)
    entries: list[tuple[str, dict]] = []
    if not base.exists():
        return entries
    for folder in base.iterdir():
        if not folder.is_dir():
            continue
        try:
            meta = json.loads((folder / SANDBOX_INSTANCE_META_NAME).read_text())
        except (OSError, ValueError):
            continue
        if isinstance(meta, dict):
            entries.append((folder.name, meta))
    entries.sort(key=lambda item: str(item[1].get("started_at", "")), reverse=True)
    return entries


def effective_status(meta: dict, alive=None) -> str:
    """
    Reconcile a stored status with the liveness of its recorded PID.

    Args:
        meta (dict): One registry entry.
        alive (Callable | None): Optional liveness probe (tests inject one).

    Returns:
        str: The state both UIs show ("lost" for a dead running worker).

    """
    status = str(meta.get("status", "lost"))
    if status in ("starting", "running"):
        return status if (alive or pid_alive)(meta.get("pid")) else "lost"
    return status


def reason_text(meta: dict) -> str:
    """
    Build the exit / stop reason line shown by both UIs.

    Args:
        meta (dict): One registry entry.

    Returns:
        str: Monitor verdict, signal summary, or a dashes placeholder.

    """
    reason = meta.get("reason")
    if reason:
        return str(reason)
    exit_code = meta.get("exit_code")
    if exit_code is not None:
        return exit_summary(exit_code) or str(exit_code)
    if meta.get("status") == "timedout":
        return "killed by policy timeout"
    return "-"


def elapsed_text(meta: dict) -> str:
    """
    Render a registry entry's duration the same way in both UIs.

    Args:
        meta (dict): One registry entry.

    Returns:
        str: Seconds for finished runs, "(running)" for live ones.

    """
    duration = meta.get("duration")
    if duration is not None:
        return f"{duration:.1f}s"
    started = meta.get("started_at")
    if not started:
        return "-"
    try:
        seconds = max(
            0, (datetime.now(UTC) - datetime.fromisoformat(started)).total_seconds()
        )
    except ValueError:
        return "-"
    return f"{seconds:.0f}s (running)"


def terminate_instance(
    name: str,
    *,
    allow_gui: bool = False,
    root: Path | None = None,
    alive=None,
    worker_check=None,
) -> int:
    """
    Stop one registry instance by app name (shared CLI/GUI action).

    A stored PID is only signalled after its identity is checked; a planted
    meta.json must never let a user kill an unrelated process. GUI-detonated
    runs are explicitly tagged and may opt in with ``allow_gui``.

    Args:
        name (str): App folder name from `ps` / Processes.
        allow_gui (bool): Accept entries whose source is "gui".

    Returns:
        int: 0 on success, 1 on failure.

    """
    folder = app_folder(name, Path(root or APPS_DIR))
    is_alive = alive or pid_alive
    is_worker = worker_check or is_corebytes_worker
    if folder is None:
        return 1
    meta = _read_meta(folder)
    if not meta:
        return 1  # no registered instance to act on
    pid = meta.get("pid")
    if is_alive(pid):
        # Only signal a process whose identity we verified; a planted meta
        # must never let a user kill an unrelated live process.
        if not is_worker(pid) and not (allow_gui and meta.get("source") == "gui"):
            return 1
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return 1
        for _ in range(10):
            if not is_alive(pid):
                break
            time.sleep(0.05)
        if is_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                return 1
    # Even when the PID is already gone (the app was closed normally), the
    # bookkeeping must still reach a terminal state or cleanup keeps the
    # folder forever.
    meta["status"] = "stopped"
    meta["reason"] = "stopped by user"
    try:
        write_meta(folder / SANDBOX_INSTANCE_META_NAME, meta)
    except OSError:
        return 1
    return 0


def _read_meta(folder: Path) -> dict:
    """
    Return one folder's registry entry, or an empty dict when unreadable.
    """
    try:
        return json.loads((folder / SANDBOX_INSTANCE_META_NAME).read_text())
    except (OSError, ValueError):
        return {}


def cleanup_instances(root: Path | None = None) -> tuple[list[str], list[str]]:
    """
    Remove finished instance folders (shared CLI/GUI action).

    Args:
        root (Path | None): Registry root; defaults to ``APPS_DIR``.

    Returns:
        tuple[list[str], list[str]]: Removed and failed app names.

    """
    base = Path(root or APPS_DIR)
    removed: list[str] = []
    failed: list[str] = []
    if not base.exists():
        return removed, failed
    for folder in base.iterdir():
        if not folder.is_dir():
            continue
        meta = _read_meta(folder)
        status = meta.get("status")
        if status not in TERMINAL_STATUSES:
            # "lost" is often only a *derived* status: the app was closed
            # normally, its PID is dead, but the file still says "running".
            # Only reconcile entries that actually have a PID - an entry
            # without one is still starting up and must be left alone.
            if (
                meta.get("pid")
                and effective_status(meta, alive=pid_alive) not in TERMINAL_STATUSES
            ):
                continue
            if not meta.get("pid"):
                continue
        try:
            shutil.rmtree(folder)
            removed.append(meta.get("app") or folder.name)
        except OSError:
            failed.append(meta.get("app") or folder.name)
    return removed, failed


def build_worker_parser() -> argparse.ArgumentParser:
    """
    Build the background worker's argument parser.

    Returns:
        argparse.ArgumentParser: The worker's own options plus positional
        sample arguments after the standard -- separator.

    """
    parser = argparse.ArgumentParser(
        prog="python -m corebytes.sandbox.background",
        description="Run one sandboxed sample detached, streaming its evidence "
        "into the app folder's run.log and reporting state in meta.json.",
    )
    parser.add_argument(
        "--file",
        dest="file",
        required=True,
        help="absolute path of the sample to detonate",
    )
    parser.add_argument(
        "--log",
        dest="log",
        required=True,
        help="absolute path of the run.log to stream the trace and output into",
    )
    parser.add_argument(
        "--log-mode",
        dest="log_mode",
        choices=["o", "a"],
        required=True,
        help="open run.log in overwrite (o) or append (a) mode",
    )
    parser.add_argument(
        "--meta",
        dest="meta",
        required=True,
        help="absolute path of the meta.json state file to maintain",
    )
    parser.add_argument(
        "sample_args",
        nargs=argparse.REMAINDER,
        help="arguments for the sample itself; put them after --",
    )
    return parser


def run_worker(argv: list[str] | None = None) -> int:
    """
    Worker entry point: one detached sandbox run with live log and meta.

    The worker mirrors the CLI's --log formatting line for line (header,
    live [strace] stream, transcript, Sandbox result) so both run kinds
    produce comparable evidence files. Everything that would normally go
    to the terminal lands in run.log instead, because the spawn detached
    all three streams.

    Args:
        argv (list[str] | None): Worker arguments (default: sys.argv).

    Returns:
        int: 0 when the run completed the worker lifecycle, 1 when the
            sandbox itself failed to start.

    """
    args = build_worker_parser().parse_args(argv)
    file = Path(args.file)
    meta_file = Path(args.meta)
    log_file = Path(args.log)
    sample_args: list[str] = [token for token in args.sample_args if token != "--"]
    started = datetime.now(UTC).isoformat()
    policy_name = "unknown"

    def update_meta(**fields) -> None:
        """
        Merge fields into the worker meta.json (atomic write).
        """
        meta = {
            "status": "starting",
            "pid": os.getpid(),
            "file": file.name,
            "policy": policy_name,
            "argv": sample_args,
            "started_at": started,
            "log": str(log_file),
            "exit_code": None,
            "duration": None,
            "reason": None,
        }
        meta.update(fields)
        write_meta(meta_file, meta)

    # The first record lands before the sandbox is built: even a failed
    # policy resolution leaves an honest "failed" state behind instead of
    # a bare "lost".
    update_meta()

    # Security boundary (§2.8): the detached worker is a non-interactive
    # entry point (reached directly via COREBYTES_WORKER in the frozen
    # build), so it must enforce the standing block itself. A file whose
    # bytes already carry a malicious verdict is never detonated here,
    # exactly as the interactive pipeline refuses it. Fail closed.
    try:
        from corebytes.core.analysis_cache import AnalysisCache, hash_file

        digest, _ = hash_file(file)
        if digest and (AnalysisCache().get(digest, ()) or {}).get("blocked"):
            update_meta(
                status="refused",
                reason="blocked: these bytes were already identified as malicious",
            )
            return 1
    except OSError:
        # Cannot hash the sample: fall through to the sandbox, which runs
        # it under the resolved (hard detonate) policy and the monitor.
        pass

    try:
        # The sandbox builds its own monitor chain and scopes the
        # signal rows to the resolved policy's intent (a browser under
        # network host must not inherit the detonate connect rule).
        sandbox = LinuxSandbox(SANDBOX_CONFIG_FOLDER)
        sandbox.check_folder_exists()
        policy = resolve_policy(file, sandbox.config_folder)
        policy_name = describe(policy)["name"]
    except Exception:
        update_meta(status="failed")
        raise

    update_meta(status="running")
    # The CLI's prompt hands over "o" or "a"; those are choice letters,
    # not open modes - translate before touching the file.
    handle = open(log_file, "a" if args.log_mode == "a" else "w", encoding="utf-8")
    try:
        # Same header shape as the CLI's --log: file, policy, trace mode.
        # The argv line documents how the instance was called (ps shows
        # the name only, the log is the detail evidence).
        handle.write(
            "\n".join(
                [
                    f"CoreBytes run log, analysis {started}",
                    f"file: {file.name}",
                    f"policy: {policy_name}",
                    f"argv: {' '.join(sample_args) if sample_args else '(none)'}",
                    "trace: live syscall stream (strace)",
                    "",
                ]
            )
        )
        handle.flush()

        def emit_trace(line: str) -> None:
            """
            Append one strace line to the background run log.
            """
            handle.write(f"[strace] {line}\n")
            handle.flush()

        try:
            result = sandbox.run(file, sample_args, policy, trace_consumer=emit_trace)
        except (SandboxLaunchError, RuntimeError) as error:
            handle.write(f"[sandbox] {error}\n")
            handle.flush()
            update_meta(status="failed")
            return 1

        if result.output:
            handle.write(
                "\n".join(
                    [
                        "output:",
                        *(
                            f"  {line}" if line else ""
                            for line in result.output.splitlines()
                        ),
                    ]
                )
                + "\n"
            )
        else:
            handle.write("output:\n  (no output)\n")
        handle.write(
            "\n".join(
                [
                    f"[sandbox] backend={result.backend} limits={result.limits} "
                    f"seccomp={result.seccomp} stopped={result.stopped} "
                    f"timed_out={result.timed_out} "
                    f"honeypots={result.honeypots_planted} "
                    f"duration={result.duration_seconds}s",
                    f"Sandbox result: {result.exit_code}",
                ]
            )
            + "\n"
        )
        handle.flush()
        update_meta(
            status=status_of(result),
            exit_code=result.exit_code,
            duration=result.duration_seconds,
            reason=stop_reason(result) or exit_summary(result.exit_code),
        )
        return result.exit_code if result.exit_code is not None else 1
    finally:
        handle.close()


if __name__ == "__main__":
    sys.exit(run_worker())
