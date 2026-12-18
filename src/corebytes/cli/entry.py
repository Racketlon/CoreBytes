#!/usr/bin/env python3
"""
CoreBytes executable mode dispatch (CoreBytes 2.0, Phase 2 groundwork).

CoreBytes 2.0 is one executable with several modes (TODO.md Phase 2):

    corebytes <file> [flags]     the classic analysis CLI (the default)
    corebytes gui                the PySide6 desktop shell
    corebytes daemon             the per-user background service (not yet built)
    corebytes helper             the privileged root helper (not yet built)
    corebytes run --profile <n>  launch an app box
    corebytes settings ...       view and change the user-tunable settings

This module is the single entry point the `corebytes` console script and the
frozen binary resolve to. It is deliberately thin and does its own argument
peeking *before* importing anything heavy, for two reasons:

  * The privileged ``helper`` mode (CLAUDE.md invariant 11) must reach its
    dispatch without dragging in the GUI, the pipeline or the sandbox stack.
    Only the mode keyword is inspected here; the heavy module for the chosen
    mode is imported lazily, inside its branch.
  * The sandbox worker re-exec (`WORKER_ENV`) has to win before any mode
    parsing, exactly as it did when the console script pointed straight at
    ``cli.main``.

The ``daemon``, ``run`` (app box) and ``settings`` modes are real and delegate
to their own modules. The ``helper`` mode here is a **fail-closed stub**: the
privileged helper is a separate, root-only binary (``corebytes-helper``), so this
unprivileged entry point refuses it and exits non-zero (CLAUDE.md invariants 2,
8, 11). No mode reached here runs a sample, grants a capability or acts as root.
"""

import os
import sys

from corebytes.config.constants import WORKER_ENV

# The bare-word first arguments that select a non-default mode. Anything else -
# a path, a flag such as ``--version``, or no argument at all - is the classic
# analysis CLI, so every existing ``corebytes <file> [flags]`` invocation keeps
# working unchanged. (A file literally named after a mode must be given with a
# leading path, e.g. ``./gui``; this ambiguity is documented in the README.)
_MODES = frozenset({"gui", "daemon", "helper", "run", "settings"})

# Exit status for a mode that this build does not implement yet. Non-zero so a
# caller (a script, a systemd unit, a test) can never mistake "refused because
# unimplemented" for success - the fail-closed contract (invariant 8).
_EXIT_UNIMPLEMENTED = 2


def _refuse_unimplemented(mode: str, detail: str) -> int:
    """
    Report that a mode is not available in this build and fail closed.

    Args:
        mode (str): The mode keyword the user asked for.
        detail (str): A one-line explanation of what the mode will do once
            it exists, shown after the refusal.

    Returns:
        int: ``_EXIT_UNIMPLEMENTED`` always; the caller passes it to
            ``sys.exit`` so the process ends non-zero.
    """
    # Plain stderr, no rich/console import: the helper path in particular must
    # stay free of heavy imports, and a refusal needs nothing more.
    print(
        f"corebytes {mode}: not available in this build.\n{detail}",
        file=sys.stderr,
    )
    return _EXIT_UNIMPLEMENTED


def _run_helper(argv: list[str]) -> int:
    """
    Dispatch the privileged helper mode (fail-closed stub).

    The helper is the only component that will run as root. It is a fixed menu
    of typed operations, never a shell (CLAUDE.md invariant 11), and it is not
    implemented in this build, so it refuses. It is handled here, before any
    heavy import, so the eventual real helper never pulls in the GUI or the
    analysis stack.

    Args:
        argv (list[str]): Arguments after the ``helper`` keyword (ignored while
            the mode is a stub).

    Returns:
        int: A non-zero exit status (the mode is unimplemented).
    """
    return _refuse_unimplemented(
        "helper",
        "The privileged helper (a fixed menu of typed operations, run as "
        "root) is planned for a later phase and is intentionally absent here.",
    )


def _run_daemon(argv: list[str]) -> int:
    """
    Launch the per-user daemon: the unprivileged downloads-triage service.

    The daemon watches the configured folders for new downloads and runs a
    static-only triage on each, notifying the user. It never detonates and never
    reaches the network (CLAUDE.md invariants 2, 10). The import is lazy so the
    default CLI and the helper path never pay for the engine import.

    Args:
        argv (list[str]): Arguments after the ``daemon`` keyword (unused for
            now; accepted for a stable signature).

    Returns:
        int: The daemon's exit status (0 on a clean shutdown).
    """
    from corebytes.daemon import run as run_daemon

    return run_daemon(argv)


def _run_app_box(argv: list[str]) -> int:
    """
    Launch an app box: ``corebytes run --profile <name> [-- <args>]``.

    Resolves and validates the profile, has the privileged helper create and
    delegate the box's cgroup, then launches the app under bubblewrap inside
    that cgroup. Every failure is fail-closed (the app never runs unconfined).
    The import is lazy so the default CLI and the helper path never pay for it.

    Args:
        argv (list[str]): Arguments after the ``run`` keyword.

    Returns:
        int: The box process's exit status, or non-zero on a launch failure.
    """
    from corebytes.appbox.launcher import run_cli

    return run_cli(argv)


def _run_settings(argv: list[str]) -> int:
    """
    View and change the user-tunable settings (``corebytes settings ...``).

    A thin, dependency-light view over ``config.settings``: it lists, reads,
    changes or resets the curated allowlist of tunables (entropy level, Hybrid
    Analysis timeout, ...). It can only touch settings in that allowlist, so it
    can never reach a confinement knob. The import is lazy so the other modes do
    not pay for it.

    Args:
        argv (list[str]): Arguments after the ``settings`` keyword.

    Returns:
        int: A process exit status (0 on success, non-zero on error).
    """
    from corebytes.cli.settings_cli import run_cli

    return run_cli(argv)


def _run_gui(argv: list[str]) -> int:
    """
    Launch the PySide6 desktop shell.

    Unlike the stubbed modes this one is real: it is the same shell as the
    ``corebytes-gui`` console script, reached here as ``corebytes gui``. The
    import is lazy so the default CLI and the helper path never load PySide6.

    Args:
        argv (list[str]): Arguments after the ``gui`` keyword (the GUI reads
            ``sys.argv`` itself; nothing extra is passed in yet).

    Returns:
        int: 0 on a normal GUI exit, or a non-zero status when the GUI extra
            is not installed.
    """
    try:
        from corebytes.gui.main import main_app
    except ImportError as exc:
        # Fail closed with a clear cause rather than a bare traceback: the GUI
        # extra (PySide6) is optional and may simply be absent.
        print(
            f"corebytes gui: the GUI is not available ({exc}). Install the "
            "'gui' extra (pyside6) to use it.",
            file=sys.stderr,
        )
        return _EXIT_UNIMPLEMENTED
    main_app()
    return 0


def _force_utf8_stdio() -> None:
    """
    Make stdout/stderr UTF-8 on Windows so Unicode output never crashes a run.

    CoreBytes prints Unicode (the banner's box-drawing, panel borders) through
    rich. On Windows a legacy console - or, more commonly, redirected output
    (``corebytes file.exe > log.txt``) - defaults to a code page like cp1252,
    where rich's legacy renderer raises ``UnicodeEncodeError`` and aborts the
    whole analysis before the sandbox even runs. Reconfiguring the streams to
    UTF-8 with ``errors="replace"`` turns a hard crash into, at worst, a few
    substituted glyphs, so the analysis always completes. Guarded and best-effort:
    it is skipped on non-Windows and whenever the streams cannot be reconfigured
    (e.g. a captured test buffer), and never raises.

    Returns:
        None.
    """
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            # A stream that refuses reconfiguration (already detached, or not a
            # real text stream) is left as-is: output robustness is best-effort,
            # never a reason to fail the run.
            continue


def main() -> None:
    """
    Resolve the executable's mode and hand over to it.

    Order matters: the sandbox worker re-exec is honoured first (it travels as
    an environment variable, not an argument), then an explicit mode keyword,
    and otherwise the classic analysis CLI. The classic CLI is imported lazily
    so that choosing another mode - especially ``helper`` - does not pay for
    the pipeline's imports.

    Returns:
        None. Each terminal branch calls ``sys.exit`` (directly or via the
        delegated entry point), so this function does not return normally for
        the mode branches; the default CLI returns through ``cli.main.main``.
    """
    # 1. The sandbox worker re-exec must win before any mode parsing: a frozen
    #    worker is launched as the same binary with WORKER_ENV=1 and sandbox
    #    flags (not a mode keyword) in argv. Keep this identical to the behaviour
    #    the console script had when it pointed straight at cli.main.
    if os.environ.get(WORKER_ENV) == "1":
        from corebytes.sandbox.background import run_worker

        sys.exit(run_worker(sys.argv[1:]))

    # The worker above pipes raw trace bytes and must keep its stdio untouched;
    # every other path is user-facing text, so make Windows stdio UTF-8 now so a
    # cp1252 console/redirect cannot crash the banner or any panel mid-analysis.
    _force_utf8_stdio()

    # 2. Explicit mode keyword as the first argument.
    mode = sys.argv[1] if len(sys.argv) > 1 else None
    if mode in _MODES:
        rest = sys.argv[2:]
        if mode == "helper":
            sys.exit(_run_helper(rest))
        if mode == "daemon":
            sys.exit(_run_daemon(rest))
        if mode == "gui":
            sys.exit(_run_gui(rest))
        if mode == "run":
            sys.exit(_run_app_box(rest))
        if mode == "settings":
            sys.exit(_run_settings(rest))

    # 3. Default: the classic analysis CLI, unchanged. Imported here so the
    #    mode branches above never trigger its (moderately heavy) imports.
    from corebytes.cli.main import main as cli_main

    cli_main()


if __name__ == "__main__":
    main()
