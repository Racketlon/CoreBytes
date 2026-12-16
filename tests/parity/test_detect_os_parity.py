"""
OS-detection parity: Python reference vs the Rust port.

CLAUDE.md §3.2 migration rule: a Python analyser is replaced only once its Rust
port returns the *same* facts on the parity corpus. This module encodes that
gate for ``DetectOS._detect_format_python`` - the byte-only magic-byte
classifier - against ``corebytes_engine.detect_os_format``.

Until the engine exposes ``detect_os_format(bytes) -> str`` the Rust half does
not exist yet, so every case skips (the suite stays green). Once the port lands
under that name, these cases compare it string-for-string against the Python
reference across the whole corpus and fail on any drift. Only the byte-only path
is compared; the shell-script-by-suffix fallback is a filename concern that
never reaches the engine.
"""

from __future__ import annotations

from typing import Callable, Optional

import pytest

import corpus
from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine
from corebytes.analysis.static.detect_os import DetectOS

# The name the Rust port exposes on the engine module. Keep this in step with
# the PyO3 export.
RUST_DETECT_OS_ATTR = "detect_os_format"


def _rust_detect_os() -> Optional[Callable[[bytes], str]]:
    """
    Return the Rust format detector, or ``None`` if it is not available yet.

    A missing engine, a failed schema gate, or an engine without the export all
    mean "not ported yet" - the caller skips rather than fails.

    Returns:
        Optional[Callable[[bytes], str]]: The callable, or ``None``.
    """
    try:
        engine = load_engine()
    except RustEngineUnavailable:
        return None
    return getattr(engine, RUST_DETECT_OS_ATTR, None)


@pytest.mark.parametrize("name", sorted(corpus.byte_samples()))
def test_detect_os_matches_python_reference(name: str) -> None:
    """
    The Rust detector equals the Python reference on every corpus sample.

    The detector only ever reads the leading bytes, so each full corpus sample
    exercises the same header path the engine sees in production.

    Args:
        name (str): The corpus sample under test.

    Returns:
        None
    """
    rust_fn = _rust_detect_os()
    if rust_fn is None:
        pytest.skip(
            "corebytes_engine exposes no "
            f"{RUST_DETECT_OS_ATTR}() yet (detect_os not ported)"
        )
    data = corpus.byte_samples()[name]
    # Compare against the pure-Python reference, never _header_description (which
    # dispatches to the engine and adds the filename fallback) - otherwise this
    # would compare Rust to Rust.
    expected = DetectOS._detect_format_python(data)
    actual = rust_fn(data)
    assert actual == expected
