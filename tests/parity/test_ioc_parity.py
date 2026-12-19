"""
IoC-extraction parity: Python reference vs the Rust port.

CLAUDE.md §3.2 migration rule: a Python analyser is replaced only once its Rust
port returns the *same* facts on the parity corpus. This module encodes that
gate for ``IOCExtractor`` - every ``IOCResult`` field (ips, urls, domains,
ports, socket_structures, dlls, apis, file_paths, commands) must match the
pure-Python reference across the whole corpus, in both ``structural`` modes.

When the engine (or its ``IocScanner`` class) is absent the extractor has no
native scanner, so these cases skip (the suite stays green). Once the port is
built, they compare the engine-backed ``extract`` against ``_extract_python``
field-for-field and fail on any drift.
"""

from __future__ import annotations

from dataclasses import asdict

import pytest

import corpus
from corebytes.analysis.static.ioc_extractor import IOCExtractor


@pytest.mark.parametrize("structural", [True, False])
@pytest.mark.parametrize("name", sorted(corpus.byte_samples()))
def test_ioc_matches_python_reference(name: str, structural: bool) -> None:
    """
    The engine-backed extract equals the Python reference on every sample.

    Args:
        name (str): The corpus sample under test.
        structural (bool): Whether socket-structure scanning is enabled.

    Returns:
        None
    """
    extractor = IOCExtractor()
    if extractor._scanner is None:
        pytest.skip("corebytes_engine exposes no IocScanner yet (ioc not ported)")
    data = corpus.byte_samples()[name]
    # Reference is the pure-Python path; extract() dispatches to the engine.
    expected = asdict(extractor._extract_python(data, structural))
    actual = asdict(extractor.extract(data, structural))
    assert actual == expected
