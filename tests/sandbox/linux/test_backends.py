"""
Tests for the Sandbox Backends module.
We test that the bubblewrap command carries the isolation flags, the
private filesystem view, the network and seccomp switches.
"""

from pathlib import Path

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

    def test_browser_policy_shares_network(self, tmp_path):
        """
        A network = host policy shares the host network.
        """
        # The browser default grants ~/Downloads; point it at the test
        # folder so the backend never creates a path in the real home.
        from dataclasses import replace

        command = backends.build_bwrap_command(
            replace(default_policy("browser"), fs_write=[str(tmp_path / "Downloads")]),
            "/bin/echo",
            [],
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

    def test_browser_allows_nested_userns(self, tmp_path):
        """
        The browser policy keeps nested user namespaces available.
        """
        from dataclasses import replace

        command = backends.build_bwrap_command(
            replace(default_policy("browser"), fs_write=[str(tmp_path / "Downloads")]),
            "/bin/echo",
            [],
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

    def test_gui_xauthority_stays_inside_the_sandbox_home(self, monkeypatch, tmp_path):
        """
        The X cookie must not create /home/<real-user> in the tmpfs home.
        """
        auth = tmp_path / ".Xauthority"
        auth.write_text("cookie")
        monkeypatch.setenv("DISPLAY", ":0.0")
        monkeypatch.setenv("XAUTHORITY", str(auth))
        from dataclasses import replace

        policy = replace(
            default_policy("detonate", name="gui-home"), gui=True, trace=False
        )
        command = backends.build_bwrap_command(policy, "/bin/echo", [])
        # The cookie's bind destination is the in-sandbox home, so bwrap
        # never materialises /home/<real-user> inside the tmpfs /home.
        assert "/home/corebytes/.Xauthority" in command
        source = str(auth)
        assert command[command.index(source) + 1] == "/home/corebytes/.Xauthority"
        assert str(Path.home()) not in command
        xa = command.index("XAUTHORITY")
        assert command[xa + 1] == "/home/corebytes/.Xauthority"

    def test_persistent_app_home_is_the_real_user_home(self):
        """
        A persistent app home is the user's real home, bound at its own path.
        Trusted programs (app/browser) keep their state in ~/.config, so
        the persistent home must be the actual home folder - and it must
        keep its host path inside the sandbox, otherwise apps would hunt
        for their config under a made-up home.
        """
        command = backends.build_bwrap_command(
            default_policy("app", name="h2"), "/bin/echo", []
        )
        real_home = str(Path.home())
        assert command[command.index("--bind") + 1] == real_home
        assert command[command.index("--bind") + 2] == real_home

    def test_persistent_detonate_home_stays_private(self, monkeypatch, tmp_path):
        """
        An untrusted persistent home is never the user's real home.
        The detonate intent keeps a private per-policy folder under
        APPS_DIR appearing as /home/corebytes - the blank-life property
        behaviour analysis depends on survives even a hand-edited TOML
        that sets home_mode = "persistent" for a sample.
        """
        monkeypatch.setattr(backends.filesystem, "APPS_DIR", tmp_path)
        policy = default_policy("detonate", name="h3")
        policy.home_mode = "persistent"
        command = backends.build_bwrap_command(policy, "/bin/echo", [])
        assert command[command.index("--bind") + 2] == "/home/corebytes"
        assert str(tmp_path / "h3") in command
        assert str(tmp_path / "h3") != str(Path.home())

    def test_detonate_shadows_the_identity_files(self, monkeypatch, tmp_path):
        """
        An untrusted run reads fake /etc/passwd and /etc/group, not the host's.
        The sample must believe it is user corebytes in /home/corebytes;
        the real user database would name the analyst and every other
        host account. The fake bind mounts last on purpose, so it wins
        over the earlier runtime view mount of the same file.
        """
        monkeypatch.setattr(backends.filesystem, "APPS_DIR", tmp_path)
        command = backends.build_bwrap_command(
            default_policy("detonate", name="h4"), "/bin/echo", []
        )
        fake_passwd = str(tmp_path / "fake-etc" / "passwd")
        fake_group = str(tmp_path / "fake-etc" / "group")
        # The fake bind is ["--ro-bind", fake, /etc/...]; its /etc target
        # must follow the source directly in the same triple.
        assert command[command.index(fake_passwd) + 1] == "/etc/passwd"
        assert command[command.index(fake_group) + 1] == "/etc/group"
        # The shadowing mount must come after the real file's mount.
        ld_cache_index = command.index("/etc/ld.so.cache")
        assert command.index(fake_passwd) > ld_cache_index

    def test_persistent_app_keeps_the_real_identity_files(self, monkeypatch, tmp_path):
        """
        A trusted persistent app still reads the host's user database.
        The real home is bound at its own path, so the real /etc/passwd
        matches what GUI programs expect; no fake bind may shadow it.
        """
        monkeypatch.setattr(backends.filesystem, "APPS_DIR", tmp_path)
        command = backends.build_bwrap_command(
            default_policy("app", name="h5"), "/bin/echo", []
        )
        assert str(tmp_path / "fake-etc") not in command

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
