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

import logging
from types import ModuleType
from typing import Callable, TypeVar

_log = logging.getLogger(__name__)

T = TypeVar("T")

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


def run_with_engine_fallback(
    engine_call: Callable[[], T],
    python_call: Callable[[], T],
    *,
    context: str,
    reraise: tuple[type[BaseException], ...] = (),
) -> T:
    """Run the native-engine path, falling back to the Python reference on error.

    Summary:
        Call ``engine_call``. If it raises one of the analyser's *contract*
        exceptions (``reraise`` — e.g. ``pefile.PEFormatError`` for the PE
        parser), let it propagate: that is the agreed answer and both backends
        raise it identically. If it raises anything else — an engine bug, a
        ``PyRuntimeError``, a panic turned into an exception — log it and run
        ``python_call`` instead, so analysis still completes.

        This never treats a Rust failure as "clean" (CLAUDE.md invariant 9): the
        fallback performs the *same* analysis the Python reference would, which
        parity guarantees yields the same facts, only slower. It is the per-call
        complement to :func:`load_engine`'s load-time gate.

    Args:
        engine_call (Callable[[], T]): The native-engine path.
        python_call (Callable[[], T]): The pure-Python reference path.
        context (str): A short label for the log line (e.g. ``"parse_pe"``).
        reraise (tuple[type[BaseException], ...]): Exception types that are the
            analyser's parse-error contract and must propagate unchanged.

    Returns:
        T: The engine result, or the Python result if the engine path failed
            with a non-contract error.
    """
    try:
        return engine_call()
    except reraise:
        # The analyser's own parse-error contract (e.g. "not a valid PE"): the
        # Python path raises it too, so propagate rather than redo the work.
        raise
    except Exception as exc:
        # Any other engine failure: degrade to the Python reference so the
        # pipeline keeps working (invariant 9 — never "clean" on a Rust error).
        _log.warning(
            "native engine path %r failed (%s); using the Python fallback",
            context,
            exc,
        )
        return python_call()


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
