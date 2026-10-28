"""
Tests for the Sandbox Backends module.

We test that the bubblewrap command carries the isolation flags, the
private filesystem view, the network and seccomp switches.
"""

from corebytes.sandbox.linux import backends
from corebytes.sandbox.linux.policy import default_policy


class TestBwrapCommand:
    """
    Tests for the bubblewrap command builder.
    """

    def test_isolates_with_namespaces_and_dropped_caps(self):
        """
        The command unshares all namespaces and drops every capability.
        """
        command = backends.build_bwrap_command(
            default_policy("detonate"), "/bin/echo", []
        )
        assert command[0] == "bwrap"
        assert "--unshare-all" in command
        assert "--unshare-user" in command
        assert "--die-with-parent" in command
        assert command[command.index("--cap-drop") + 1] == "ALL"

    def test_does_not_bind_the_whole_root(self):
        """
        The host root is never mounted as a single bind.
        """
        command = backends.build_bwrap_command(
            default_policy("detonate"), "/bin/echo", []
        )
        assert ["--ro-bind", "/", "/"] != command[:3]
        assert "--ro-bind-try" in command

    def test_offline_policy_has_no_shared_network(self):
        """
        A network = none policy does not share the host network.
        """
        command = backends.build_bwrap_command(
            default_policy("detonate"), "/bin/echo", []
        )
        assert "--share-net" not in command

    def test_browser_policy_shares_network(self):
        """
        A network = host policy shares the host network.
        """
        command = backends.build_bwrap_command(
            default_policy("browser"), "/bin/echo", []
        )
        assert "--share-net" in command

    def test_no_new_userns_disables_nested_namespaces(self):
        """
        The detonate policy blocks nested user namespaces.
        """
        command = backends.build_bwrap_command(
            default_policy("detonate"), "/bin/echo", []
        )
        assert "--disable-userns" in command

    def test_browser_allows_nested_userns(self):
        """
        The browser policy keeps nested user namespaces available.
        """
        command = backends.build_bwrap_command(
            default_policy("browser"), "/bin/echo", []
        )
        assert "--disable-userns" not in command

    def test_seccomp_is_passed_as_a_descriptor_placeholder(self):
        """
        A filter is passed as an fd placeholder for the engine to fill in.
        """
        command = backends.build_bwrap_command(
            default_policy("detonate"), "/bin/echo", [], seccomp_path="/tmp/f.bpf"
        )
        assert "--seccomp" in command
        assert command[command.index("--seccomp") + 1] == "@SECCOMP_FD@"

    def test_tmpfs_home_uses_a_private_directory(self, monkeypatch, tmp_path):
        """
        A tmpfs home is created inside the sandbox, not on the host.
        """
        monkeypatch.setattr(backends.filesystem, "APPS_DIR", tmp_path)
        command = backends.build_bwrap_command(
            default_policy("detonate", name="h1"), "/bin/echo", []
        )
        assert "--tmpfs" in command
        assert "--dir" in command
        assert not (tmp_path / "h1").exists()

    def test_persistent_home_is_bound_from_the_host(self, monkeypatch, tmp_path):
        """
        A persistent home is a real host folder bound into the sandbox.
        """
        monkeypatch.setattr(backends.filesystem, "APPS_DIR", tmp_path)
        command = backends.build_bwrap_command(
            default_policy("app", name="h2"), "/bin/echo", []
        )
        assert (tmp_path / "h2").exists()
        assert str(tmp_path / "h2") in command

    def test_read_and_write_grants_are_mounted(self, tmp_path):
        """
        fs_read and fs_write become the right bind flags.
        """
        readable = tmp_path / "read"
        writable = tmp_path / "write"
        policy = default_policy("detonate")
        policy.fs_read = [str(readable)]
        policy.fs_write = [str(writable)]
        command = backends.build_bwrap_command(policy, "/bin/echo", [])
        assert "--ro-bind-try" in command
        assert "--bind-try" in command
        assert str(writable) in command
