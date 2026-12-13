"""
Tests for the single-source CoreBytes version.

The version used to be a literal baked into the welcome banner, which drifted
to ``1.0.0`` while the package was ``1.1.0``. These tests pin the version to
the one declared in ``pyproject.toml`` so a banner/flag can never disagree
with the packaged release again.
"""

import tomllib
from pathlib import Path

from corebytes.cli.display import welcome
from corebytes.version import __version__, get_version


def _declared_version() -> str:
    """Read the version straight from pyproject.toml (the single source)."""
    root = Path(__file__).resolve().parents[2]
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["version"]


def test_version_matches_pyproject():
    """
    The resolved version equals the one declared in pyproject.toml.
    """
    assert get_version() == _declared_version()
    assert __version__ == _declared_version()


def test_version_is_not_stale_literal():
    """
    Regression: the version is not the old hardcoded ``1.0.0``.
    """
    assert __version__ != "1.0.0"


def test_banner_shows_resolved_version(capsys):
    """
    The welcome banner prints the resolved version, not a literal.
    """
    welcome()
    out = capsys.readouterr().out
    assert f"CoreBytes v{__version__}" in out
