"""
Tests for the Windows sandbox policy module.
Same shape as the Linux policy tests: the built-ins per intent, the
validation errors, the TOML round trip and the box-name sanitation
checked as data, without any backend.
"""

import pytest

from pathlib import Path

from corebytes.sandbox.windows.policy import (
    INTENTS,
    NETWORK_MODES,
    Policy,
    PolicyError,
    default_policy,
    detonate_policy,
    load_policy,
    policy_to_toml,
)


class TestDefaults:
    def test_detonate_runs_traced_and_disposable(self):
        policy = default_policy("detonate")
        assert policy.intent == "detonate"
        assert policy.trace is True
        assert policy.home_mode == "tmpfs"
        assert policy.timeout > 0
        # Fail-closed: an untrusted sample gets no egress by default,
        # the same default the Linux detonate policy carries.
        assert policy.network == "none"
        # finding #26: a detonated sample must not keep the analyst's admin
        # token (the 1.19.1 launch wedge that forced this off is gone).
        assert policy.drop_admin is True

    def test_app_keeps_persistent_contents(self):
        policy = default_policy("app")
        assert policy.home_mode == "persistent"
        assert policy.trace is False
        # A normal tool keeps the rights it expects; only detonate drops them.
        assert policy.drop_admin is False

    def test_browser_keeps_admin_rights(self):
        # A browser is a normal host program, not a detonation.
        assert default_policy("browser").drop_admin is False

    def test_browser_grants_host_network(self):
        policy = default_policy("browser")
        assert policy.network == "host"

    def test_detonate_policy_names_and_sanitizes_the_sample(self):
        sample = detonate_policy(Path("/tmp/Evil Sample.exe"))
        assert sample.name.startswith("sample-")
        # The space in "Evil Sample" must not survive into a box section
        # name: Sandboxie box names are ini section names.
        assert " " not in sample.name

    def test_unknown_intent_raises(self):
        with pytest.raises(PolicyError):
            default_policy("virtualmachine")


class TestValidation:
    def test_bad_network_raises(self):
        with pytest.raises(PolicyError):
            Policy(name="net", network="bridge")

    def test_bad_home_mode_raises(self):
        with pytest.raises(PolicyError):
            Policy(name="home", home_mode="ramfs")

    def test_bad_timeout_raises(self):
        with pytest.raises(PolicyError):
            Policy(name="time", timeout=-1)

    def test_expand_is_the_identity_for_windows(self):
        policy = default_policy("detonate")
        # There are no path fields to expand on Windows; the engine
        # calls expand() unconditionally on either platform.
        assert policy.expand() is policy


class TestToml:
    def test_round_trip(self, tmp_path):
        policy = Policy(name="wifi-evil", intent="detonate", network="host", timeout=11)
        target = tmp_path / "wifi-evil.toml"
        target.write_text(policy_to_toml(policy), encoding="utf-8")
        loaded = load_policy(target)
        assert loaded.name == "wifi-evil"
        assert loaded.network == "host"
        assert loaded.timeout == 11

    def test_unknown_keys_rejected(self, tmp_path):
        target = tmp_path / "x.toml"
        target.write_text('name = "x"\nseccomp = "denylist"\n', encoding="utf-8")
        with pytest.raises(PolicyError):
            load_policy(target)


def test_shared_constants_match_the_linux_meter():
    """
    The intent names are the monitor's row scope; they must not drift.
    """
    assert INTENTS == ("detonate", "app", "browser")
    assert set(NETWORK_MODES) == {"none", "host"}
