"""
Tests for the Resource Limits module.
We test that a policy without caps is left untouched, that a capped
policy is wrapped in a cgroup scope when the user manager is available,
and that the fallback preexec function is always callable.
"""

from pathlib import Path

from corebytes.sandbox.linux import limits
from corebytes.sandbox.linux.policy import Policy, default_policy


class TestWantsCgroup:
    """
    Tests for the "does this policy need caps" check.
    """

    def test_no_caps_means_no_cgroup(self):
        """
        A policy with every cap at zero does not ask for a cgroup.
        """
        policy = Policy(name="plain", memory_mb=0, pids_max=0, cpu_percent=0)
        assert limits.wants_cgroup(policy) is False

    def test_detonate_wants_cgroup(self):
        """
        The detonate policy asks for a cgroup.
        """
        assert limits.wants_cgroup(default_policy("detonate")) is True


class TestWrapWithLimits:
    """
    Tests for wrapping a command in a cgroup scope.
    """

    def test_uncapped_command_is_unchanged(self):
        """
        A command without caps is returned untouched.
        """
        command = ["bwrap", "--", "/bin/echo"]
        policy = Policy(name="plain", memory_mb=0, pids_max=0, cpu_percent=0)
        wrapped, mechanism = limits.wrap_with_limits(command, policy)
        assert wrapped == command
        assert mechanism == "none"

    def test_capped_command_uses_a_known_mechanism(self):
        """
        A capped command reports cgroup2 or the rlimits fallback.
        """
        command = ["bwrap", "--", "/bin/echo"]
        wrapped, mechanism = limits.wrap_with_limits(
            command, default_policy("detonate")
        )
        assert mechanism in ("cgroup2", "rlimits")
        if mechanism == "cgroup2":
            assert wrapped[0] == "systemd-run"
        else:
            assert wrapped == command


class TestLimitPreexec:
    """
    Tests for the fallback rlimit function.
    """

    def test_returns_a_callable(self):
        """
        The preexec function is always callable.
        """
        function = limits.limit_preexec(default_policy("app"), cgroup_used=True)
        assert callable(function)

    def test_applies_without_error(self):
        """
        Calling the function never raises, even with hard caps for an app.
        """
        function = limits.limit_preexec(default_policy("app"), cgroup_used=False)
        function()

    def _captured_limits(self, monkeypatch, policy, cgroup_used):
        import resource

        applied: dict[int, int] = {}
        monkeypatch.setattr(
            limits, "_set_limit", lambda rid, value: applied.__setitem__(rid, value)
        )
        limits.limit_preexec(policy, cgroup_used=cgroup_used)()
        return applied, resource

    def test_detonate_without_cgroup_caps_memory_via_rlimit_as(self, monkeypatch):
        """
        Finding #12: with no cgroup MemoryMax, the detonate memory cap is
        enforced through RLIMIT_AS instead of going unenforced.
        """
        from corebytes.config.constants import MIB
        from corebytes.sandbox.linux.policy import detonate_policy

        policy = detonate_policy(Path("/usr/bin/echo"))
        applied, resource = self._captured_limits(monkeypatch, policy, False)
        assert applied.get(resource.RLIMIT_AS) == policy.memory_mb * MIB

    def test_rlimit_nproc_is_never_set(self, monkeypatch):
        """
        Finding #12: RLIMIT_NPROC counts per host UID, so it must never be
        applied - neither for an app nor for a detonate run.
        """
        import resource

        from corebytes.sandbox.linux.policy import detonate_policy

        for cgroup_used in (True, False):
            applied, _ = self._captured_limits(
                monkeypatch, detonate_policy(Path("/usr/bin/echo")), cgroup_used
            )
            assert resource.RLIMIT_NPROC not in applied

    def test_cgroup_run_does_not_duplicate_the_memory_cap(self, monkeypatch):
        """
        When the cgroup owns MemoryMax, the rlimit fallback must not also
        cap address space (it would race with the stronger mechanism).
        """
        import resource

        from corebytes.sandbox.linux.policy import detonate_policy

        applied, _ = self._captured_limits(
            monkeypatch, detonate_policy(Path("/usr/bin/echo")), True
        )
        assert resource.RLIMIT_AS not in applied
