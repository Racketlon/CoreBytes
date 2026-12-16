"""Loader and version gate for the native Rust engine (``corebytes_engine``).

This module owns the Python side of the Python <-> Rust boundary (CLAUDE.md
§3.2). The native engine returns parsed *facts* in a versioned schema; it never
decides a verdict (invariant 9). Before any facts are used, this loader checks
that the engine's ``schema_version`` matches the version this Python build was
written against, and turns a missing engine, a call failure or a version
mismatch into a parse error, failing closed (invariant 8) rather than treating
an unknown-shaped result as "clean".

Phase 0 exposes only version introspection; real analysers are added in Phase 1
and go through this same gate.
"""

from __future__ import annotations

from types import ModuleType

# The fact-schema version this Python build was written against. It must match
# the Rust ``corebytes_schema::SCHEMA_VERSION``. A mismatch means the bundled
# engine and this Python layer disagree on fact shapes; that is a parse error,
# never "clean" (CLAUDE.md invariants 8 and 9).
EXPECTED_SCHEMA_VERSION: int = 1


class RustEngineUnavailable(RuntimeError):
    """The native engine could not be imported or failed its version check.

    Callers treat this as a parse error and fall back to the hardest outcome
    (fail closed), never to "allow" or "clean".
    """


def load_engine() -> ModuleType:
    """Import the native engine and verify its fact-schema version.

    Summary:
        Import ``corebytes_engine`` and confirm its reported ``schema_version``
        equals :data:`EXPECTED_SCHEMA_VERSION`. Any failure fails closed.

    Returns:
        ModuleType: The imported ``corebytes_engine`` module.

    Raises:
        RustEngineUnavailable: If the module cannot be imported, its
            ``schema_version()`` call fails, or the reported version does not
            match :data:`EXPECTED_SCHEMA_VERSION`.
    """
    try:
        import corebytes_engine
    except Exception as exc:  # import failure (not built / wrong ABI) = fail closed
        raise RustEngineUnavailable(
            f"corebytes_engine could not be imported: {exc}"
        ) from exc

    try:
        reported = int(corebytes_engine.schema_version())
    except Exception as exc:  # a broken/foreign module answering the name = fail closed
        raise RustEngineUnavailable(
            f"corebytes_engine.schema_version() failed: {exc}"
        ) from exc

    if reported != EXPECTED_SCHEMA_VERSION:
        # The engine speaks a different fact schema than this build expects;
        # refuse to read its facts rather than misinterpret them.
        raise RustEngineUnavailable(
            f"corebytes_engine schema version {reported} "
            f"!= expected {EXPECTED_SCHEMA_VERSION}"
        )

    return corebytes_engine


def engine_available() -> bool:
    """Report whether the native engine loads and matches the expected schema.

    Summary:
        A non-raising convenience wrapper around :func:`load_engine`, for code
        that chooses between the Rust path and the Python reference path.

    Returns:
        bool: True if :func:`load_engine` succeeds, False otherwise.
    """
    try:
        load_engine()
        return True
    except RustEngineUnavailable:
        return False
