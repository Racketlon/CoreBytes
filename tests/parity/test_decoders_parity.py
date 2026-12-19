"""
Decoder parity: pure-Python reference vs the Rust port.

CLAUDE.md §3.2 migration rule: a Python analyser is replaced only once its Rust
port returns the *same* result on the parity corpus. This module encodes that
gate for the two shellcode decoders - ``MathDecoder`` (single-byte XOR/ADD/SUB/
ROL/ROR brute force) and ``FormatDecoder`` (hex/base64/UTF-16-LE) - comparing
the engine path (``_decode_rust``) against the pure-Python reference
(``_decode_python``) field by field on the same inputs.

Beyond the fixed corpus, the math cases are stress-tested with many random
XOR-encoded payloads and the format cases with random base64/hex of random
bytes, because the subtle risks are tie-breaking in the math selection and
base64 trailing-bit handling - both only surface across many inputs.

When the engine is absent the cases skip, so the suite stays green until the
port is built.
"""

from __future__ import annotations

import base64
import random

import pytest

from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine
from corebytes.analysis.static.decoders.decoder_result import DecoderResult
from corebytes.analysis.static.decoders.format_decoder import FormatDecoder
from corebytes.analysis.static.decoders.math_decoder import MathDecoder

import corpus


def _engine_ready() -> bool:
    """
    Report whether the engine exposes the decoder functions.

    Returns:
        bool: True if both ``math_decode`` and ``format_decode`` are present.
    """
    try:
        engine = load_engine()
    except RustEngineUnavailable:
        return False
    return hasattr(engine, "math_decode") and hasattr(engine, "format_decode")


def _as_tuple(result: DecoderResult) -> tuple:
    """
    Reduce a ``DecoderResult`` to the fields parity compares.

    Args:
        result (DecoderResult): A decoder result.

    Returns:
        tuple: ``(success, decoded_data, metadata, error_message)`` - the
            decoder_name is fixed per decoder and not compared.
    """
    return (
        result.success,
        result.decoded_data,
        result.metadata,
        result.error_message,
    )


@pytest.mark.skipif(not _engine_ready(), reason="engine decoders not built")
@pytest.mark.parametrize("name", sorted(corpus.decoder_samples()))
def test_math_decoder_matches_reference(name: str) -> None:
    """
    The math port equals the Python reference on every decoder sample.

    Args:
        name (str): The sample under test.

    Returns:
        None
    """
    data = corpus.decoder_samples()[name]
    decoder = MathDecoder()
    # Both paths assume the shared len >= 4 guard in decode(); the samples clear
    # it. Compare the two backends directly.
    assert len(data) >= 4
    assert _as_tuple(decoder._decode_rust(data)) == _as_tuple(
        decoder._decode_python(data)
    )


@pytest.mark.skipif(not _engine_ready(), reason="engine decoders not built")
@pytest.mark.parametrize("name", sorted(corpus.decoder_samples()))
def test_format_decoder_matches_reference(name: str) -> None:
    """
    The format port equals the Python reference on every decoder sample.

    Args:
        name (str): The sample under test.

    Returns:
        None
    """
    data = corpus.decoder_samples()[name]
    decoder = FormatDecoder()
    assert _as_tuple(decoder._decode_rust(data)) == _as_tuple(
        decoder._decode_python(data)
    )


@pytest.mark.skipif(not _engine_ready(), reason="engine decoders not built")
@pytest.mark.parametrize(
    "name", sorted(corpus.byte_samples()) + sorted(corpus.decoder_samples())
)
def test_both_decoders_agree_on_general_corpus(name: str) -> None:
    """
    Both decoders agree on the general corpus too (mostly no-hit / no-format).

    This exercises the failure paths and odd inputs (structured headers, high
    entropy, empty) where the two backends must still produce identical results.

    Args:
        name (str): The sample under test.

    Returns:
        None
    """
    samples = {**corpus.byte_samples(), **corpus.decoder_samples()}
    data = samples[name]

    fmt = FormatDecoder()
    assert _as_tuple(fmt._decode_rust(data)) == _as_tuple(fmt._decode_python(data))

    # The math brute force runs only on len >= 4 (the shared decode() guard).
    if len(data) >= 4:
        math = MathDecoder()
        assert _as_tuple(math._decode_rust(data)) == _as_tuple(
            math._decode_python(data)
        )


@pytest.mark.skipif(not _engine_ready(), reason="engine decoders not built")
def test_math_decoder_random_xor_stress() -> None:
    """
    Random XOR-encoded payloads: the two backends agree on every one.

    The tie-breaking in the math selection (higher key wins an equal ratio) is
    the subtle part; many random inputs flush it out.

    Returns:
        None
    """
    rng = random.Random(1337)
    decoder = MathDecoder()
    for _ in range(300):
        length = rng.randint(4, 64)
        plain = bytes(rng.randint(32, 126) for _ in range(length))
        key = rng.randint(1, 255)
        encoded = bytes(b ^ key for b in plain)
        assert _as_tuple(decoder._decode_rust(encoded)) == _as_tuple(
            decoder._decode_python(encoded)
        )


@pytest.mark.skipif(not _engine_ready(), reason="engine decoders not built")
def test_format_decoder_random_base64_and_hex_stress() -> None:
    """
    Random base64 and hex of random bytes: the two backends agree on every one.

    Random base64 flushes out the trailing-bit edge (the Rust engine is
    configured to allow non-canonical trailing bits to match Python's lenient
    ``b64decode``); random hex covers the hex path and its ordering before
    base64.

    Returns:
        None
    """
    rng = random.Random(90210)
    decoder = FormatDecoder()
    for _ in range(300):
        raw = bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 40)))
        for encoded in (base64.b64encode(raw), raw.hex().encode("ascii")):
            assert _as_tuple(decoder._decode_rust(encoded)) == _as_tuple(
                decoder._decode_python(encoded)
            )
