"""
Tests for the Sandbox Filesystem module.
We test that the runtime view contains the system trees, that the
per-app home lives under the apps directory, that the fake /etc
skeleton names only the sandbox user and that the bind helper
picks the right read-only versus writable flag.
"""

import os

import pytest

from corebytes.sandbox.linux import filesystem
from corebytes.sandbox.policy import PolicyError


class TestRuntimeReadonlyPaths:
    """
    Tests for the minimal read-only runtime view.
    """

    def test_contains_all_runtime_roots(self):
        """
        Every runtime root is part of the view.
        """
        paths = filesystem.runtime_readonly_paths()
        for root in filesystem.SANDBOX_RUNTIME_ROOTS:
            assert root in paths

    def test_contains_selected_etc_entries(self):
        """
        The view adds the whitelisted /etc entries and nothing else.
        """
        paths = filesystem.runtime_readonly_paths()
        assert "/etc/ld.so.cache" in paths
        assert "/etc/ssl" in paths
        # The whole /etc tree must never be mounted.
        assert "/etc" not in paths


class TestSandboxHome:
    """
    Tests for the per-app home directory.
    """

    def test_is_named_after_the_policy(self):
        """
        The home folder carries the policy name under the apps directory.
        """
        home = filesystem.sandbox_home("my-policy")
        assert home.name == "my-policy"
        assert str(home.parent) == str(filesystem.APPS_DIR)

    def test_name_cannot_escape_the_apps_directory(self, monkeypatch, tmp_path):
        """
        A direct Policy caller cannot turn a name into ../ traversal.
        """
        monkeypatch.setattr(filesystem, "APPS_DIR", tmp_path)
        for name in ("../../.ssh", "..", "/tmp/evil", "sub/folder"):
            with pytest.raises(PolicyError):
                filesystem.sandbox_home(name)


class TestFakeIdentity:
    """
    Tests for the fake /etc skeleton that names the sandbox user.
    """

    def test_passwd_maps_the_sandbox_uid_to_corebytes(self, monkeypatch, tmp_path):
        """
        The fake passwd names the current uid corebytes and hides others.
        """
        monkeypatch.setattr(filesystem, "APPS_DIR", tmp_path)
        folder = filesystem.fake_identity_folder()
        content = (folder / "passwd").read_text()
        assert f"corebytes:x:{os.getuid()}:{os.getgid()}:" in content
        assert "root:x:0:0:root:/root" in content
        assert "nobody:x:65534:65534:nobody" in content
        # No host usernames may appear in the shadow database.
        assert "andreas" not in content
        assert content.count("corebytes:x:") == 1

    def test_group_defines_the_sandbox_group(self, monkeypatch, tmp_path):
        """
        The fake group maps the current gid to the corebytes group.
        """
        monkeypatch.setattr(filesystem, "APPS_DIR", tmp_path)
        folder = filesystem.fake_identity_folder()
        content = (folder / "group").read_text()
        assert f"corebytes:x:{os.getgid()}:" in content
        assert "root:x:0:" in content
        assert "nogroup:x:65534:" in content

    def test_home_entry_points_at_the_sandbox_home(self, monkeypatch, tmp_path):
        """
        The corebytes passwd entry carries the given in-sandbox home.
        """
        monkeypatch.setattr(filesystem, "APPS_DIR", tmp_path)
        folder = filesystem.fake_identity_folder(home="/home/elsewhere")
        content = (folder / "passwd").read_text()
        assert "corebytes:/home/elsewhere:/bin/sh" in content

    def test_hides_host_identity_follows_the_home_view(self):
        """
        The cloak applies to standard homes and not to the real user home.
        """
        from corebytes.sandbox.linux.policy import default_policy

        detonate = default_policy("detonate")
        assert filesystem.hides_host_identity(detonate) is True
        app = default_policy("app")
        if app.home_mode == "persistent":
            assert filesystem.hides_host_identity(app) is False


class TestBindArguments:
    """
    Tests for the bubblewrap bind helper.
    """

    def test_read_only_uses_ro_bind_try(self):
        """
        A read-only bind keeps working when the path is missing.
        """
        args = filesystem.bind_arguments("/etc/ssl")
        assert args == ["--ro-bind-try", "/etc/ssl", "/etc/ssl"]

    def test_writable_uses_bind_try(self):
        """
        A writable bind uses the try variant as well.
        """
        args = filesystem.bind_arguments("/tmp/work", writable=True)
        assert args == ["--bind-try", "/tmp/work", "/tmp/work"]
