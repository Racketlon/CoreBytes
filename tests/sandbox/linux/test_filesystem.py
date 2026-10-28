"""
Tests for the Sandbox Filesystem module.

We test that the runtime view contains the system trees, that the
per-app home lives under the apps directory and that the bind helper
picks the right read-only versus writable flag.
"""

from corebytes.sandbox.linux import filesystem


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
