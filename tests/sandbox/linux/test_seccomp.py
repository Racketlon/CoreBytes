"""
Tests for the Seccomp Filter module.
We test that libseccomp can be found, that the filter modes compile into
a non-empty BPF program and that "off" and unknown modes behave as
documented.
"""

from pathlib import Path

import pytest

from corebytes.sandbox.linux import seccomp


class TestTraceSyscalls:
    """
    Finding #27: the tracer's un-blocked syscalls are applied tree-wide, so
    they must stay minimal. Only ptrace is required; the cross-process memory
    primitives must not be handed to the sample.
    """

    def test_trace_allow_is_only_ptrace(self):
        from corebytes.config.configs import SANDBOX_TRACE_SYSCALLS

        assert SANDBOX_TRACE_SYSCALLS == ("ptrace",)

    def test_process_vm_primitives_are_not_unblocked(self):
        from corebytes.config.configs import (
            SANDBOX_SECCOMP_DENYLIST,
            SANDBOX_TRACE_SYSCALLS,
        )

        for name in ("process_vm_readv", "process_vm_writev"):
            # Denied by default and never re-opened by the trace allow set.
            assert name in SANDBOX_SECCOMP_DENYLIST
            assert name not in SANDBOX_TRACE_SYSCALLS


class TestSeccompAvailable:
    """
    Tests for the libseccomp availability probe.
    """

    def test_reports_a_boolean(self):
        """
        The probe returns a real boolean on any host.
        """
        assert isinstance(seccomp.seccomp_available(), bool)


class TestBuildProgram:
    """
    Tests for compiling the BPF program.
    """

    @pytest.mark.skipif(
        not seccomp.seccomp_available(), reason="libseccomp not installed"
    )
    def test_denylist_compiles(self):
        """
        The denylist mode compiles into a non-empty BPF program.
        """
        raw = seccomp.build_seccomp_program("denylist")
        assert raw is not None
        assert len(raw) > 0

    @pytest.mark.skipif(
        not seccomp.seccomp_available(), reason="libseccomp not installed"
    )
    def test_allowlist_compiles(self):
        """
        The allowlist mode compiles into a non-empty BPF program.
        """
        assert seccomp.build_seccomp_program("allowlist")

    def test_off_returns_none(self):
        """
        The "off" mode produces no filter.
        """
        assert seccomp.build_seccomp_program("off") is None

    def test_unknown_mode_is_rejected(self):
        """
        An unknown mode raises a ValueError.
        """
        with pytest.raises(ValueError):
            seccomp.build_seccomp_program("sometimes")


class TestWriteProgram:
    """
    Tests for writing the filter to a file for bubblewrap.
    """

    @pytest.mark.skipif(
        not seccomp.seccomp_available(), reason="libseccomp unavailable"
    )
    def test_writes_a_readable_file(self, tmp_path):
        """
        The written file exists and holds BPF bytes.
        """
        path = seccomp.write_seccomp_program("denylist", str(tmp_path))
        assert path is not None
        assert Path(path).exists()
        assert Path(path).read_bytes()

    def test_off_writes_nothing(self, tmp_path):
        """
        Mode "off" produces no file.
        """
        assert seccomp.write_seccomp_program("off", str(tmp_path)) is None
