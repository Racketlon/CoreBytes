"""
Entropy parity: Python reference vs the Rust port.

CLAUDE.md §3.2 migration rule: a Python analyser is replaced only once its Rust
port returns the *same* facts on the parity corpus. This module encodes that
gate for the first port target, ``Entropy.calculate_shannon_entropy``.

Until ``corebytes_engine`` exposes ``shannon_entropy(bytes) -> float`` the Rust
half does not exist yet, so every case skips (the suite stays green). The moment
the port lands under that name, these cases compare it byte-for-byte against the
Python reference across the whole corpus and fail on any drift.
"""

from __future__ import annotations

from typing import Callable, Optional

import pytest

import corpus
from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine
from corebytes.analysis.static.entropy import Entropy

# The name the Rust port is expected to expose on the engine module. Keep this
# in step with the PyO3 export when entropy is ported (Phase 1).
RUST_ENTROPY_ATTR = "shannon_entropy"

# Shannon entropy is compared as a float; allow only floating-point noise, not a
# different algorithm. The Rust port must match the reference to this tolerance.
ABS_TOLERANCE = 1e-9


def _rust_entropy() -> Optional[Callable[[bytes], float]]:
    """
    Return the Rust entropy function, or ``None`` if it is not available yet.

    A missing engine, a failed schema gate, or an engine without the entropy
    export all mean "not ported yet" - the caller skips rather than fails.

    Returns:
        Optional[Callable[[bytes], float]]: The callable, or ``None``.
    """
    try:
        engine = load_engine()
    except RustEngineUnavailable:
        return None
    return getattr(engine, RUST_ENTROPY_ATTR, None)


@pytest.mark.parametrize("name", sorted(corpus.byte_samples()))
def test_entropy_matches_python_reference(name: str) -> None:
    """
    The Rust entropy equals the Python reference on every corpus sample.

    Skips cleanly while the port does not exist, so this file is safe to run on
    the current tree and becomes a hard gate the instant entropy is ported.

    Args:
        name (str): The corpus sample under test.

    Returns:
        None
    """
    rust_fn = _rust_entropy()
    if rust_fn is None:
        pytest.skip(
            "corebytes_engine exposes no "
            f"{RUST_ENTROPY_ATTR}() yet (entropy not ported)"
        )
    data = corpus.byte_samples()[name]
    # Compare against the pure-Python reference, never the public method (which
    # now dispatches to the engine) - otherwise this would compare Rust to Rust.
    expected = Entropy()._shannon_entropy_python(data)
    actual = rust_fn(data)
    assert actual == pytest.approx(expected, abs=ABS_TOLERANCE)
