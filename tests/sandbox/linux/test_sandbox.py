"""
Tests for the Linux Sandbox module.
We test the sandbox setup and, when a backend is installed, run a real
program to prove the fence holds: output is captured, a host secret stays
invisible and the wall-clock timeout kills the program.
"""

import shutil
from pathlib import Path

import pytest

from corebytes.sandbox.linux.policy import default_policy
from corebytes.sandbox.linux.sandbox import LinuxSandbox

HAS_BACKEND = bool(shutil.which("bwrap"))
PYTHON = "/usr/bin/python3"


class TestLinuxSandboxSetup:
    """
    Tests that do not run a program.
    """

    def test_init(self):
        """
        The sandbox starts with an unset backend and empty output.
        """
        sandbox = LinuxSandbox()
        assert sandbox.backend == "unset"
        assert sandbox.last_output == ""

    def test_check_folder_exists_creates_it(self, tmp_path):
        """
        The configuration folder is created when it is missing.
        """
        folder = tmp_path / "policies"
        sandbox = LinuxSandbox(config_folder=folder)
        sandbox.check_folder_exists()
        assert folder.exists()

    def test_missing_file_raises(self, tmp_path):
        """
        Running a file that does not exist raises FileNotFoundError.
        """
        sandbox = LinuxSandbox()
        with pytest.raises(FileNotFoundError):
            sandbox.run_sandbox(tmp_path / "missing.elf")


@pytest.mark.skipif(not HAS_BACKEND, reason="no sandbox backend installed")
class TestLinuxSandboxRun:
    """
    Tests that execute a program inside the sandbox.
    """

    def test_runs_a_program_and_captures_output(self):
        """
        A simple program runs and its output is captured.
        """
        sandbox = LinuxSandbox()
        result = sandbox.run(
            Path("/bin/echo"), ["sandbox-alive"], default_policy("detonate", name="r1")
        )
        assert result.exit_code == 0
        assert "sandbox-alive" in result.output
        assert result.backend == "bwrap"

    def test_host_home_secret_stays_invisible(self, tmp_path):
        """
        A file in the real home cannot be read by an untrusted detonate run.
        The detonate intent never gets the real user home: even a
        hand-edited persistent sheet keeps the private per-policy folder
        as its home, so the sample's blank life stays blank and host
        secrets (state, keys, ~/.config) stay outside the fence.
        """
        secret = Path.home() / ".corebytes-test-secret"
        secret.write_text("top-secret-value")
        try:
            probe = (
                "import pathlib\n"
                f"p = pathlib.Path({str(secret)!r})\n"
                "print('READ', p.read_text()) if p.exists() else print('INVISIBLE')\n"
            )
            policy = default_policy("detonate", name="r2")
            policy.home_mode = "persistent"  # hostile TOML edit must not help
            sandbox = LinuxSandbox()
            result = sandbox.run(Path(PYTHON), ["-c", probe], policy)
            assert "top-secret-value" not in result.output
            assert "INVISIBLE" in result.output
        finally:
            secret.unlink()

    def test_api_keys_do_not_leak_through_proc1_environ(self, monkeypatch):
        """
        CoreBytes' own secrets never reach the box via /proc/1/environ.

        bwrap is PID 1 inside the box and --clearenv does not scrub its own
        environment, so a sample can read /proc/1/environ. The box must be
        spawned with a scrubbed environment, never CoreBytes' own: otherwise an
        API key loaded from .env into os.environ (here a canary) would be
        readable by a detonated sample. Found in the lab: linpeas pulled the
        real VirusTotal / Hybrid Analysis keys out of /proc/*/environ.
        """
        # A stand-in for a real API key, placed where config.env would put one.
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "LEAK-CANARY-DO-NOT-ESCAPE")
        probe = (
            "import pathlib\n"
            "data = pathlib.Path('/proc/1/environ').read_bytes()\n"
            "print('LEAK' if b'LEAK-CANARY' in data else 'CLEAN')\n"
        )
        sandbox = LinuxSandbox()
        result = sandbox.run(
            Path(PYTHON), ["-c", probe], default_policy("detonate", name="rk")
        )
        # The box could read PID 1's environ (same uid) - it simply found no
        # secret there, because we scrubbed the spawn environment.
        assert "CLEAN" in result.output
        assert "LEAK-CANARY" not in result.output

    def test_timeout_kills_the_program(self):
        """
        A program that runs too long is killed and flagged as timed out.
        """
        policy = default_policy("detonate", name="r3")
        policy.timeout = 2
        sandbox = LinuxSandbox()
        result = sandbox.run(
            Path(PYTHON), ["-c", "import time; time.sleep(60)"], policy
        )
        assert result.timed_out is True
        # Killed by the process-group SIGTERM, so the exit matches POSIX
        # signal semantics (-15), never a program exit code.
        assert result.exit_code == -15

    def test_monitor_stops_a_misbehaving_program(self):
        """
        Behaviour the sample executes, not what it prints, ends the run.
        The sample renames a file inside its sandbox tmpfs to an
        encrypted-looking extension; the trace monitor kills long
        before the schedule timeout of 60 s.
        """
        policy = default_policy("detonate", name="r5")
        policy.timeout = 60
        sandbox = LinuxSandbox()
        result = sandbox.run(
            Path(PYTHON),
            [
                "-c",
                "import os;"
                " open('/tmp/target.txt', 'w').close();"
                " Os = None;"
                " os.rename('/tmp/target.txt', '/tmp/target.encoded.CRYPT');"
                " import time; time.sleep(60)",
            ],
            policy,
        )
        assert result.stopped is True
        assert result.timed_out is False
        assert result.duration_seconds < 10
        # The kill reason must stay in the visible output even when a
        # chatty run scrolls evidence out of the tail window.
        assert "[sandbox] signal:" in result.output
        assert "encrypted-looking extension" in result.output
        # The hidden syscall stream is the raw evidence itself.
        assert "CRYPT" in result.trace

    def test_sample_output_reaches_the_user_without_trace_noise(self):
        """
        With trace on, the user sees the sample's output, not strace lines.
        """
        policy = default_policy("detonate", name="clean-out")
        policy.timeout = 20
        sandbox = LinuxSandbox()
        result = sandbox.run(
            Path(PYTHON),
            ["-c", "print('MARKER-SAMPLE-STDOUT', flush=True)"],
            policy,
        )
        assert result.exit_code == 0
        assert "MARKER-SAMPLE-STDOUT" in result.output
        assert "execve(" not in result.output
        # The hidden stream is a real strace run (the execve line itself
        # scrolled past the tail window of python's chatty startup).
        assert "exit_group" in result.trace

    def test_run_sandbox_returns_an_exit_code(self):
        """
        The convenience method returns the program exit code.
        """
        sandbox = LinuxSandbox()
        code = sandbox.run_sandbox(
            Path("/bin/echo"), ["hi"], default_policy("detonate", name="r4")
        )
        assert code == 0

    def test_relative_path_is_executed(self, tmp_path, monkeypatch):
        """
        A sample named "sample" or "./sample" runs exactly like an absolute one.
        execvp does not search the current directory and Path collapses
        "./x" to "x", so the binary handed to the backend must be absolute.
        This is the regression test for "bwrap: execvp calculator: No such
        file or directory".
        """
        program = tmp_path / "hello.py"
        program.write_text("#!/bin/sh\necho hello-relative\n")
        program.chmod(0o755)
        monkeypatch.chdir(tmp_path)

        for name in ("hello.py", "./hello.py"):
            sandbox = LinuxSandbox()
            code = sandbox.run_sandbox(Path(name), [], None)
            assert code == 0, name
            assert "hello-relative" in sandbox.last_output
