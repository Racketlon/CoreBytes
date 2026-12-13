"""
CoreBytes Version

Single source of truth for the running CoreBytes version. The number lives
in ``pyproject.toml``; this module exposes it at run time so banners and the
``--version`` flag never drift from the packaged metadata again.

Resolution order:
  1. Installed distribution metadata (the normal case, including the editable
     ``uv sync`` install) via ``importlib.metadata``.
  2. A direct read of ``pyproject.toml`` when CoreBytes runs straight from a
     source checkout that was never installed.
  3. A clearly-marked placeholder when neither is available, so a missing
     version is visible rather than silently wrong.
"""

from importlib.metadata import PackageNotFoundError, version as _dist_version
from pathlib import Path

#: Shown when the version cannot be resolved at all; the suffix makes an
#: unresolved version obvious instead of masquerading as a real release.
_UNKNOWN = "0.0.0+unknown"


def _from_pyproject() -> str | None:
    """
    Read the version straight from ``pyproject.toml`` in a source checkout.

    Used only when the distribution is not installed, so there is no metadata
    to read. The file is the project's single declared version, so reading it
    keeps a from-source run in step with an installed one.

    Returns:
        str | None: The declared version, or None if the file is missing or
        cannot be parsed.

    """
    # version.py lives at src/corebytes/version.py, so the repository root is
    # two parents up from the containing package directory.
    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    try:
        import tomllib

        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        return data.get("project", {}).get("version")
    except Exception:
        # A missing or malformed file must never crash the CLI over a banner.
        return None


def get_version() -> str:
    """
    Return the CoreBytes version string.

    Returns:
        str: The installed distribution version, the source-checkout version,
        or a marked placeholder when neither can be resolved.

    """
    try:
        return _dist_version("corebytes")
    except PackageNotFoundError:
        return _from_pyproject() or _UNKNOWN


#: The resolved version, computed once at import.
__version__ = get_version()
