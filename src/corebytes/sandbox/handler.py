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
from corebytes.sandbox.linux.policy import Policy
from corebytes.sandbox.linux.sandbox import LinuxSandbox


class SandboxHandler:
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
        self.sandbox: LinuxSandbox | None
        if os == "Linux":
            # No monitor argument: the sandbox builds its own chain and
            # re-resolves it per resolved policy intent inside run(),
            # because the signal rows are intent-scoped. self.monitor
            # above stays the platform default for callers that only
            # want to scan.
            self.sandbox = LinuxSandbox(configs.SANDBOX_CONFIG_FOLDER)
        else:
            # No platform branch for this OS yet: run_sandbox answers -2
            # with an honest message (Windows, Darwin, ...).
            self.sandbox = None
        self.last_output = ""

    def run_sandbox(
        self,
        file_path: Path,
        argv: list[str] | None = None,
        policy: Policy | None = None,
        trace_consumer: Callable[[str], None] | None = None,
    ) -> int:
        """
        Run the sandbox for the given file.

        Args:
            file_path (Path): Path to the file to run in the sandbox.
            argv (list[str] | None): Arguments passed to the sandboxed binary.
            policy (Policy | None): The platform policy to apply, or None
                for the platform's resolved default for this file.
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
        )
        self.last_output = self.sandbox.last_output
        return code
