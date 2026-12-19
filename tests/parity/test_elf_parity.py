"""
ELF-parsing parity: LIEF reference vs the goblin port.

CLAUDE.md §3.2 migration rule: a Python analyser is replaced only once its Rust
port returns the *same* facts on the parity corpus. This module encodes that
gate for ``ELFAnalyzer`` - the native (goblin) path must produce the same
imports, libraries and section map (name, bytes, entropy, address, offset,
exec/encoded flags) as the LIEF path, on every ELF sample.

When the engine (or its ``parse_elf`` function) is absent the cases skip (the
suite stays green). Once the port is built, they compare the two paths
field-for-field and fail on any drift.
"""

from __future__ import annotations

from dataclasses import asdict

import pytest

import corpus
from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine
from corebytes.analysis.static.elf_analyzer import ELFAnalyzer


def _engine_has_parse_elf() -> bool:
    """
    Report whether the engine exposes ``parse_elf``.

    Returns:
        bool: True if the native ELF parser is available.
    """
    try:
        return hasattr(load_engine(), "parse_elf")
    except RustEngineUnavailable:
        return False


@pytest.mark.parametrize("name", sorted(corpus.elf_samples()))
def test_elf_matches_lief_reference(name: str) -> None:
    """
    The goblin path equals the LIEF reference on every ELF sample.

    Args:
        name (str): The ELF corpus sample under test.

    Returns:
        None
    """
    if not _engine_has_parse_elf():
        pytest.skip("corebytes_engine exposes no parse_elf() yet (elf not ported)")
    raw = corpus.elf_samples()[name]

    reference = ELFAnalyzer()
    reference._parse_python(raw)
    native = ELFAnalyzer()
    native._parse_rust(raw)

    assert native.imports == reference.imports
    assert native.libraries == reference.libraries
    # Section map: same names in the same order, same fields (bytes + entropy).
    assert list(native.sections) == list(reference.sections)
    for key in reference.sections:
        assert asdict(native.sections[key]) == asdict(reference.sections[key])
