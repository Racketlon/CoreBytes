"""
Tests for the Sandbox Policy module.
We test that the built-in policies carry the right settings for each
intent, that a detonate policy exposes only the sample folder, that a
TOML file loads into a valid policy and that invalid input is rejected.
"""

from pathlib import Path

import pytest

from corebytes.sandbox.linux.policy import (
    Policy,
    PolicyError,
    default_policy,
    describe_policy,
    detonate_policy,
    load_policy,
    resolve_policy,
)


class TestDefaultPolicy:
    """
    Tests for the built-in policy of each intent.
    """

    def test_detonate_is_offline_and_ephemeral(self):
        """
        The detonate intent is offline, ephemeral and hard-capped.
        """
        policy = default_policy("detonate")
        assert policy.intent == "detonate"
        assert policy.network == "none"
        assert policy.home_mode == "tmpfs"
        assert policy.no_new_userns is True
        assert policy.timeout > 0
        assert policy.memory_mb > 0

    def test_app_is_persistent_without_hard_caps(self):
        """
        The app intent keeps state and drops the hard resource caps.
        """
        policy = default_policy("app")
        assert policy.intent == "app"
        assert policy.home_mode == "persistent"
        assert policy.memory_mb == 0
        assert policy.timeout == 0

    def test_browser_grants_session_and_network(self):
        """
        The browser intent gets network, GUI, audio and a filtered bus.
        """
        policy = default_policy("browser")
        assert policy.intent == "browser"
        assert policy.network == "host"
        assert policy.gui is True
        assert policy.audio is True
        assert policy.dbus is True
        assert policy.dbus_talk
        # Browsers need nested user namespaces for their own sandbox.
        assert policy.no_new_userns is False

    def test_unknown_intent_is_rejected(self):
        """
        An unknown intent raises a PolicyError.
        """
        with pytest.raises(PolicyError):
            default_policy("does-not-exist")


class TestDetonatePolicy:
    """
    Tests for the sample-specific detonate policy.
    """

    def test_exposes_only_the_sample_file_read_only(self, tmp_path):
        """
        Only the sample file is readable (not its siblings), and nothing is
        writable (finding #23).

        The sample is created under ``tmp_path`` instead of naming a system
        binary: ``detonate_policy`` resolves symlinks, and on some hosts (e.g.
        CI runners that ship uutils) ``/usr/bin/echo`` is a symlink into another
        directory, so a hard-coded expected path would fail with no change in
        behaviour. Resolving both sides keeps the check host-independent.
        """
        sample = tmp_path / "echo"
        sample.write_bytes(b"\x7fELF")
        policy = detonate_policy(sample)
        # Exactly the sample file is bound, by its resolved path - nothing else.
        assert policy.fs_read == [str(sample.resolve())]
        # The parent folder itself is never bound (only the file).
        assert str(tmp_path) not in policy.fs_read
        assert policy.fs_write == []
        assert policy.name == "sample-echo"

    def test_resolves_relative_path(self):
        """
        A relative sample path is resolved to an absolute file path.
        """
        policy = detonate_policy(Path("main.py"))
        assert policy.fs_read[0].startswith("/")
        assert policy.fs_read[0].endswith("/main.py")

    def test_sibling_secret_is_not_bound(self, tmp_path):
        """
        Finding #23: a sample sitting next to a secret (the ~/.corebytes
        case) must not get that secret bound in with it.
        """
        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"x")
        (tmp_path / ".env").write_text("API_KEY=secret")
        policy = detonate_policy(sample)
        assert policy.fs_read == [str(sample.resolve())]
        assert all(".env" not in p for p in policy.fs_read)
        assert str(tmp_path) not in policy.fs_read


class TestPolicyValidation:
    """
    Tests for policy field validation.
    """

    def test_unknown_network_is_rejected(self):
        """
        An unknown network mode raises a PolicyError.
        """
        with pytest.raises(PolicyError):
            Policy(name="bad", network="sometimes")

    def test_negative_limit_is_rejected(self):
        """
        A negative resource cap raises a PolicyError.
        """
        with pytest.raises(PolicyError):
            Policy(name="bad", memory_mb=-1)

    def test_expand_replaces_home(self):
        """
        expand() turns ~ into the real home directory.
        """
        policy = Policy(name="app", fs_write=["~/Downloads"])
        expanded = policy.expand()
        assert "~" not in expanded.fs_write[0]
        assert expanded.fs_write[0].endswith("/Downloads")


class TestLoadPolicy:
    """
    Tests for loading a policy from a TOML file.
    """

    def test_loads_a_valid_file(self, tmp_path):
        """
        A valid TOML file becomes a validated policy.
        """
        path = tmp_path / "custom.toml"
        path.write_text(
            'name = "custom"\nintent = "app"\nnetwork = "none"\n'
            'fs_read = ["/etc/ssl"]\n'
        )
        policy = load_policy(path)
        assert policy.name == "custom"
        assert policy.intent == "app"
        assert policy.fs_read == ["/etc/ssl"]

    def test_rejects_unknown_key(self, tmp_path):
        """
        An unknown key in the file raises a PolicyError.
        """
        path = tmp_path / "bad.toml"
        path.write_text('name = "bad"\nmystery = 1\n')
        with pytest.raises(PolicyError):
            load_policy(path)

    def test_rejects_missing_name(self, tmp_path):
        """
        A file without a name raises a PolicyError.
        """
        path = tmp_path / "noname.toml"
        path.write_text('intent = "app"\n')
        with pytest.raises(PolicyError):
            load_policy(path)


class TestDescribePolicy:
    """
    Tests for the readable policy summary.
    """

    def test_returns_the_expected_keys(self):
        """
        The summary contains the keys the CLI and GUI read.
        """
        summary = describe_policy(Path("/usr/bin/echo"))
        assert summary["intent"] == "detonate"
        assert summary["network"] == "none"
        assert summary["home"] == "tmpfs"
        assert summary["userns"] == "disabled"
        assert summary["fs_write"] == "none"

    def test_background_intent_is_described(self):
        """
        A browser intent is described when asked for.
        """
        summary = describe_policy(Path("/usr/bin/firefox"), intent="browser")
        assert summary["intent"] == "browser"
        assert summary["network"] == "host"


class TestResolvePolicy:
    """
    Tests for the per-file policy resolution.
    """

    def test_companion_toml_wins(self, tmp_path):
        """
        A TOML named after the file stem replaces the detonate default.
        """
        sample = tmp_path / "python"
        sample.write_bytes(b"x")
        config = tmp_path / "policies"
        config.mkdir()
        (config / "python.toml").write_text(
            'name = "python-backend"\nintent = "app"\n'
            'fs_read = ["/var/www/html"]\nfs_write = ["/var/www/html/uploads"]\n'
        )
        from corebytes.sandbox.policy import mark_policy_trusted

        mark_policy_trusted(sample, config)
        policy = resolve_policy(sample, config)
        assert policy.name == "python-backend"
        assert policy.fs_read == ["/var/www/html"]
        assert policy.fs_write == ["/var/www/html/uploads"]

    def test_without_companion_the_detonate_default_applies(self, tmp_path):
        """
        No companion TOML means the hard detonate default.
        """
        sample = tmp_path / "plain"
        sample.write_bytes(b"x")
        config = tmp_path / "policies"
        config.mkdir()
        policy = resolve_policy(sample, config)
        assert policy.intent == "detonate"
        # Only the sample file is bound, not the folder holding it (#23).
        assert policy.fs_read == [str(sample.resolve())]
        assert str(tmp_path) not in policy.fs_read
        assert policy.fs_write == []

    def test_companion_detonate_always_keeps_the_sample_file(self, tmp_path):
        """
        The binary itself must be visible inside the sandbox, so a
        companion detonate policy that only lists extra scope still gets
        the sample file (not its folder) mounted implicitly (#23).
        """
        sample = tmp_path / "backend"
        sample.write_bytes(b"x")
        config = tmp_path / "policies"
        config.mkdir()
        (config / "backend.toml").write_text(
            'name = "backend"\nintent = "detonate"\nfs_read = ["/var/keys"]\n'
        )
        (config / "backend.trusted").write_text("trusted by user configuration\n")
        policy = resolve_policy(sample, config, trusted=True).expand()
        assert str(sample.resolve()) in policy.fs_read
        assert str(tmp_path.resolve()) not in policy.fs_read
        assert "/var/keys" in policy.fs_read

    def test_companion_app_does_not_get_the_sample_folder(self, tmp_path):
        """
        An app binary lives in the runtime trees, so nothing is added.
        """
        sample = tmp_path / "backend"
        sample.write_bytes(b"x")
        config = tmp_path / "policies"
        config.mkdir()
        (config / "backend.toml").write_text(
            'name = "backend"\nintent = "app"\nfs_read = ["/var/www/html"]\n'
        )
        (config / "backend.trusted").write_text("trusted by user configuration\n")
        policy = resolve_policy(sample, config, trusted=True).expand()
        assert policy.fs_read == ["/var/www/html"]

    def test_scope_limitation_leaves_outsider_paths_unknown(self, tmp_path):
        """
        Paths outside the policy scope are simply not mounted.
        """
        sample = tmp_path / "backend"
        sample.write_bytes(b"x")
        config = tmp_path / "policies"
        config.mkdir()
        (config / "backend.toml").write_text(
            'name = "backend"\nintent = "app"\nfs_read = ["/var/www/html"]\n'
        )
        (config / "backend.trusted").write_text("trusted by user configuration\n")
        policy = resolve_policy(sample, config, trusted=True).expand()
        assert "secret-dir" not in policy.fs_read[0]


class TestSavePolicy:
    """
    Tests for the TOML generator and the checked save round trip.
    """

    def test_generated_toml_is_a_valid_policy_file(self, tmp_path):
        """
        A generated file loads back into the identical policy.
        """
        from corebytes.sandbox.linux.policy import policy_to_toml, save_policy

        policy = default_policy("browser", name="cap-web")
        text = policy_to_toml(policy)
        assert text.startswith("# CoreBytes sandbox policy")
        saved = save_policy(policy, "cap-web", tmp_path)
        assert saved == tmp_path / "cap-web.toml"
        assert load_policy(saved) == policy

    def test_trace_flag_survives_the_save_round_trip(self, tmp_path):
        """
        trace must be written out, or the round trip contradicts itself.
        """
        from corebytes.sandbox.linux.policy import policy_to_toml, save_policy

        policy = default_policy("detonate", name="traced")
        assert policy.trace is True
        saved = save_policy(policy, "traced", tmp_path)
        assert load_policy(saved).trace is True
        assert "trace = true" in policy_to_toml(policy)

    def test_saved_file_is_named_after_the_file_stem(self, tmp_path):
        """
        The save name follows the sample stem, not the policy name, so the
        pipeline finds the policy again on the next run.
        """
        from corebytes.sandbox.linux.policy import save_policy

        policy = default_policy("app", name="python-backend")
        saved = save_policy(policy, "python", tmp_path)
        assert saved.name == "python.toml"
        sample = tmp_path / "python"
        sample.write_bytes(b"x")
        assert resolve_policy(sample, tmp_path).name == "python-backend"

    def test_generator_escapes_quote_characters_in_paths(self, tmp_path):
        """
        A double quote in a path cannot break out of the TOML string.
        """
        import tomllib

        from corebytes.sandbox.linux.policy import policy_to_toml

        policy = default_policy("detonate")
        policy.fs_read = ['we"ird']
        text = policy_to_toml(policy)
        raw = tomllib.loads(text)
        assert raw["fs_read"] == ['we"ird']

    def test_save_rejects_a_broken_policy_without_leaving_a_file(self, tmp_path):
        """
        A policy that would not load back leaves no TOML behind.
        """
        from corebytes.sandbox.linux.policy import save_policy

        policy = default_policy("detonate")
        policy.intent = "carriage"
        with pytest.raises(PolicyError):
            save_policy(policy, "broken", tmp_path)
        assert not (tmp_path / "broken.toml").exists()
        assert list(tmp_path.iterdir()) == [] or all(
            not item.name.endswith(".toml") for item in tmp_path.iterdir()
        )


def test_companion_cannot_relax_analysis_policy(tmp_path):
    """
    A companion TOML cannot relax confinement without a trusted marker.
    """
    from corebytes.sandbox.linux.policy import resolve_policy

    sample = tmp_path / "sample"
    sample.write_bytes(b"x")
    (tmp_path / "sample.toml").write_text(
        'name = "sample"\n'
        'intent = "browser"\n'
        'network = "host"\n'
        'home_mode = "persistent"\n'
        "gui = true\n",
        encoding="utf-8",
    )
    policy = resolve_policy(sample, tmp_path)
    assert policy.intent == "detonate"
    assert policy.network == "none"
    assert policy.home_mode == "tmpfs"
    assert policy.gui is False
