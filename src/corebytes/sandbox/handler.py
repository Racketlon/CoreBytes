"""
Sandbox Handler Module

Checks if a sandbox exists for the given OS, resolves the policy for
the given file and executes untrusted code in the sandbox.

The handler is the single entry point the engine uses. The monitor side
is resolved dynamically (see the monitoring package); the sandbox side
is one explicit if/elif per platform - adding a platform is two lines
here plus its folder, so the dispatch stays readable without any
discovery machinery.
"""

from collections.abc import Callable
from pathlib import Path

from corebytes.config import configs
from corebytes.monitoring import MonitorHandler, handler_for_platform
from corebytes.sandbox.linux.policy import Policy as LinuxPolicy
from corebytes.sandbox.linux.sandbox import LinuxSandbox
from corebytes.sandbox.result import SandboxResult
from corebytes.sandbox.windows.policy import Policy as WindowsPolicy
from corebytes.sandbox.windows.sandbox import WindowsSandbox


def policy_for_host():
    """
    Return the policy module of the host operating system.

    The CLI resolves, describes and edits policies with the platform
    module of the OS it runs on, exactly like the sandbox handler
    dispatches on the file's OS: on Windows the Sandboxie policy is the
    only one that is true about what the box enforces, on Linux the
    bwrap/strace policy is. A lazy import keeps the choice in one place
    (this module already carries both platforms).

    Returns:
        module: corebytes.sandbox.windows.policy on Windows,
            corebytes.sandbox.linux.policy everywhere else.

    """
    import os

    if os.name == "nt":
        from corebytes.sandbox.windows import policy as windows_policy

        return windows_policy
    from corebytes.sandbox.linux import policy as linux_policy

    return linux_policy


# The policy a run_sandbox caller passes is the platform's own dataclass.
# Both carry the shared intent vocabulary (INTENTS from each platform's
# policy module), so the engine and CLI can stay platform-blind about
# engine decisions while the OS layer below stays exactly informed.
Policy = LinuxPolicy | WindowsPolicy


class SandboxHandler:
    """
    Dispatch a sandbox run to the backend for the sample OS.

    The platform policy is resolved from the same OS so confinement and
    monitoring agree on what is enforced.
    """

    def __init__(self, os: str):
        """
        Initialize the sandbox handler with the file's OS from DetectOS.

        Args:
            os (str): The operating system of the file, as detected by
                DetectOS ("Linux", "Windows", ...). The monitor side
                resolves from its lowercase name; the sandbox side is
                the explicit if/elif below.

        """
        self.os = os
        try:
            self.monitor: MonitorHandler = handler_for_platform(os.lower())
        except KeyError:
            # No monitoring folder for this OS yet: the handler stays
            # silent instead of failing a detonation that could still be
            # confined by another platform.
            self.monitor = MonitorHandler([])
        self.sandbox: LinuxSandbox | WindowsSandbox | None
        # The platform sandbox's last result, passed through after every
        # run (None until then, and when no platform branch exists).
        self.last_result: SandboxResult | None = None
        if os == "Linux":
            # No monitor argument: the sandbox builds its own chain and
            # re-resolves it per resolved policy intent inside run(),
            # because the signal rows are intent-scoped. self.monitor
            # above stays the platform default for callers that only
            # want to scan.
            self.sandbox = LinuxSandbox(configs.SANDBOX_CONFIG_FOLDER)
        elif os == "Windows":
            # The Windows box resolves its own policy flavors inside
            # run() the same way; a shared policy TOML only refines a
            # platform when the platform understands its keys, so each
            # side keeps its own policy module (Windows supports the
            # same intent/network/home_mode trio with box semantics).
            self.sandbox = WindowsSandbox(configs.SANDBOX_CONFIG_FOLDER)
        else:
            # No platform branch for this OS yet: run_sandbox answers -2
            # with an honest message (macOS/Darwin, ...).
            self.sandbox = None
        self.last_output = ""

    def run_sandbox(
        self,
        file_path: Path,
        argv: list[str] | None = None,
        policy: Policy | None = None,
        trace_consumer: Callable[[str], None] | None = None,
        pid_consumer: Callable[[int], None] | None = None,
    ) -> int:
        """
        Run the sandbox for the given file.

        Args:
            file_path (Path): Path to the file to run in the sandbox.
            argv (list[str] | None): Arguments passed to the sandboxed binary.
            policy (Policy | None): The platform policy to apply
                (LinuxPolicy for a Linux file, WindowsPolicy for a PE
                sample), or None for the platform's resolved default for
                this file.
            trace_consumer (Callable[[str], None] | None): Called with every
                complete syscall trace line as it is observed, or None when
                the trace stays an internal evidence stream.

        Returns:
            int: The exit code of the sandboxed program, or -2 when no
                platform sandbox exists for this OS.

        """
        if self.sandbox is None:
            print(f"Sandbox for {self.os} is not yet supported")
            return -2
        self.sandbox.check_folder_exists()
        code = self.sandbox.run_sandbox(
            file_path=file_path,
            argv=argv,
            policy=policy,
            trace_consumer=trace_consumer,
            pid_consumer=pid_consumer,
        )
        self.last_output = self.sandbox.last_output
        self.last_result = getattr(self.sandbox, "last_result", None)
        return code
