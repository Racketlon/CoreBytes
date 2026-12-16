"""Tests for the native-engine loader and its schema-version gate.

The version-mismatch and import-failure tests run without the compiled engine,
by substituting a fake module, so the fail-closed behaviour (CLAUDE.md
invariants 8 and 9) is covered even in a pure-Python checkout. The happy-path
test is skipped when ``corebytes_engine`` is not built.
"""

from __future__ import annotations

import importlib.util
import sys
import types

import pytest

from corebytes.analysis import rust_engine


def _engine_built() -> bool:
    """True when the compiled ``corebytes_engine`` extension is importable."""
    return importlib.util.find_spec("corebytes_engine") is not None


@pytest.mark.skipif(not _engine_built(), reason="corebytes_engine not built")
def test_engine_loads_and_matches_schema() -> None:
    """A real engine build loads and reports the expected schema and info."""
    module = rust_engine.load_engine()
    assert int(module.schema_version()) == rust_engine.EXPECTED_SCHEMA_VERSION
    assert isinstance(module.engine_version(), str)
    info = module.info()
    assert info["schema_version"] == rust_engine.EXPECTED_SCHEMA_VERSION
    assert isinstance(info["engine_version"], str)
    assert rust_engine.engine_available() is True


def test_version_mismatch_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """An engine reporting a different schema version must fail closed."""
    fake = types.ModuleType("corebytes_engine")
    fake.schema_version = lambda: rust_engine.EXPECTED_SCHEMA_VERSION + 999  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "corebytes_engine", fake)

    with pytest.raises(rust_engine.RustEngineUnavailable):
        rust_engine.load_engine()
    assert rust_engine.engine_available() is False


def test_schema_call_failure_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """An engine whose schema_version() raises must fail closed, not pass."""

    def _boom() -> int:
        raise RuntimeError("corrupt engine")

    fake = types.ModuleType("corebytes_engine")
    fake.schema_version = _boom  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "corebytes_engine", fake)

    with pytest.raises(rust_engine.RustEngineUnavailable):
        rust_engine.load_engine()
