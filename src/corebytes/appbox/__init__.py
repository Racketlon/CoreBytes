"""App boxes: persistent, profile-defined sandboxes for everyday apps.

This package owns the Phase 3 app-box model on the Python side: the declarative
profile format and its fail-closed loader. A profile is *data* (CLAUDE.md §9),
never an instruction to the engine or the model; the loader validates and
resolves every field and refuses anything it cannot make safe, so a bad or
hostile profile fails closed rather than loosening confinement.

The sandbox backend that consumes a resolved profile (bubblewrap + seccomp +
Landlock + cgroups on Linux) is a later increment; this package deliberately
stops at producing a validated :class:`~corebytes.appbox.profile.Profile`.
"""

from corebytes.appbox.backend_linux import (
    AppBoxError,
    build_bwrap_command,
    helper_limits,
)
from corebytes.appbox.launcher import LaunchError, launch, resolve_profile_path
from corebytes.appbox.profile import (
    Profile,
    ProfileError,
    load_profile,
)
from corebytes.appbox.registry import BoxRegistry, BoxStatus

__all__ = [
    "Profile",
    "ProfileError",
    "load_profile",
    "BoxRegistry",
    "BoxStatus",
    "AppBoxError",
    "build_bwrap_command",
    "helper_limits",
    "launch",
    "LaunchError",
    "resolve_profile_path",
]
