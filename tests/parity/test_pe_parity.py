"""
PE-parsing parity: pefile reference vs the goblin port.

CLAUDE.md §3.2 migration rule: a Python analyser is replaced only once its Rust
port returns the *same* facts on the parity corpus. This module encodes that
gate for ``PEFileAnalyzer`` - the native (goblin) path must produce the same
section map (name, bytes, entropy, RVA, raw offset, exec/encoded flags) as the
pefile path, on every PE sample.

When the engine (or its ``parse_pe`` function) is absent the cases skip (the
suite stays green). Once the port is built, they compare the two paths
field-for-field and fail on any drift.
"""

from __future__ import annotations

from dataclasses import asdict

import pefile
import pytest

import corpus
from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine
from corebytes.analysis.static.pefile_analyzer import PEFileAnalyzer


def _engine_has_parse_pe() -> bool:
    """
    Report whether the engine exposes ``parse_pe``.

    Returns:
        bool: True if the native PE parser is available.
    """
    try:
        return hasattr(load_engine(), "parse_pe")
    except RustEngineUnavailable:
        return False


@pytest.mark.parametrize("name", sorted(corpus.pe_samples()))
def test_pe_matches_pefile_reference(name: str) -> None:
    """
    The goblin path equals the pefile reference on every PE sample.

    Args:
        name (str): The PE corpus sample under test.

    Returns:
        None
    """
    if not _engine_has_parse_pe():
        pytest.skip("corebytes_engine exposes no parse_pe() yet (pe not ported)")
    raw = corpus.pe_samples()[name]

    reference = PEFileAnalyzer()
    reference._parse_python(raw)
    native = PEFileAnalyzer()
    native._parse_rust(raw)

    # Section map: same names in the same order, same fields (bytes + entropy).
    assert list(native.sections) == list(reference.sections)
    for key in reference.sections:
        assert asdict(native.sections[key]) == asdict(reference.sections[key])

    # Derived facts: imphash, overlay, Authenticode presence and packer hints.
    assert native.imphash == reference.imphash
    assert native.overlay_offset == reference.overlay_offset
    assert native.overlay_size == reference.overlay_size
    assert native.has_authenticode == reference.has_authenticode
    assert native.packer_hints == reference.packer_hints


@pytest.mark.parametrize("name", ["empty", "benign_text", "elf_header", "pe_header"])
def test_malformed_pe_is_rejected_on_both_paths(name: str) -> None:
    """
    A blob pefile rejects is rejected by the goblin path too, same exception.

    Encodes the error-path parity (invariant 8, fail closed): the native path
    re-raises the engine's error as ``pefile.PEFormatError`` so a malformed PE
    (incl. ``pe_header``, which has no optional header) never parses on one path
    while raising on the other.

    Args:
        name (str): The non-PE / malformed corpus sample under test.

    Returns:
        None
    """
    if not _engine_has_parse_pe():
        pytest.skip("corebytes_engine exposes no parse_pe() yet (pe not ported)")
    raw = corpus.byte_samples()[name]

    with pytest.raises(pefile.PEFormatError):
        PEFileAnalyzer()._parse_python(raw)
    with pytest.raises(pefile.PEFormatError):
        PEFileAnalyzer()._parse_rust(raw)
