"""
YARA-matching parity: yara-python reference vs the YARA-X port.

CLAUDE.md §3.2 migration rule: a Python analyser is replaced only once its Rust
port returns the *same* results on the parity corpus. This module encodes that
gate for ``YaraAnalyzer`` - the native (YARA-X) path must return the same
matched rules and the same matched pattern identifiers as the yara-python path.

Why synthetic rules and files? §8 forbids real malware in the repo, and a benign
file does not trigger the real detection packs. So the parity here uses a small
set of purpose-built rules (string, hex, regex, nocase, multi-pattern) and files
that trigger controlled subsets of them - enough to prove the two engines agree
on *which* rules match and *which* patterns within them. The full vendored packs
are covered by the separate compatibility check (all compile under YARA-X).

When the engine (or its ``YaraScanner``) is absent the cases skip (the suite
stays green). Once the port is built, they compare the two paths and fail on any
drift.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from corebytes.analysis.rust_engine import RustEngineUnavailable, load_engine
from corebytes.analysis.static.yara_analyzer import YaraAnalyzer

# Synthetic rules spanning the common string kinds. Fully synthetic - the
# markers are placeholders, not a real detection signature.
_RULES = {
    "str_rule": """
rule str_rule {
    strings:
        $a = "MARKER_ALPHA"
    condition:
        $a
}
""",
    "hex_rule": """
rule hex_rule {
    strings:
        $h = { DE AD BE EF }
    condition:
        $h
}
""",
    "regex_rule": """
rule regex_rule {
    strings:
        $r = /ab[0-9]{2,4}cd/
    condition:
        $r
}
""",
    "multi_rule": """
rule multi_rule {
    strings:
        $x = "MARKER_ALPHA"
        $y = "MARKER_BETA"
        $z = "MARKER_GAMMA"
    condition:
        any of them
}
""",
    "nocase_rule": """
rule nocase_rule {
    strings:
        $n = "ShElLcOdE" nocase
    condition:
        $n
}
""",
    # Same shape as the real shikata_ga_nai rule: an integer-function magic
    # check plus hex patterns with wildcards. Exercises uint16() and byte
    # wildcards, the features most likely to differ between engines.
    "magic_rule": """
rule magic_rule {
    strings:
        $stub = { d9 74 24 f4 }
        $loop = { 31 ?? ?? 03 ?? ?? ?? 11 }
    condition:
        uint16(0) == 0x5A4D and ($stub or $loop)
}
""",
}

# Named byte payloads that trigger controlled subsets of the rules.
_SAMPLES = {
    "clean": b"nothing of interest here, just plain text",
    "alpha": b"xx MARKER_ALPHA xx",
    "hex": b"head \xde\xad\xbe\xef tail",
    "regex": b"zz ab123cd zz",
    "nocase": b"look: shellcode present",
    "beta_gamma": b"MARKER_BETA and MARKER_GAMMA but not alpha",
    "everything": (
        b"MARKER_ALPHA MARKER_BETA MARKER_GAMMA \xde\xad\xbe\xef ab42cd SHELLCODE"
    ),
    # Starts with "MZ" (uint16(0) == 0x5A4D) and carries the get-PC stub bytes.
    "mz_stub": b"MZ" + b"\x00" * 20 + b"\xd9\x74\x24\xf4" + b"\x00" * 8,
    # "MZ" plus the wildcard XOR-loop pattern (31 ?? ?? 03 ?? ?? ?? 11).
    "mz_loop": b"MZ" + b"\x00" * 16 + b"\x31\xc9\xaa\x03\xbb\xcc\xdd\x11",
    # The stub bytes but no "MZ" magic: the magic_rule condition must fail.
    "stub_no_magic": b"XX" + b"\x00" * 20 + b"\xd9\x74\x24\xf4",
}


def _engine_has_yara() -> bool:
    """
    Report whether the engine exposes ``YaraScanner``.

    Returns:
        bool: True if the native YARA matcher is available.
    """
    try:
        return hasattr(load_engine(), "YaraScanner")
    except RustEngineUnavailable:
        return False


def _rules_dir(tmp_path: Path) -> Path:
    """
    Write the synthetic rules into a temp rules directory.

    Args:
        tmp_path (Path): Pytest temp directory.

    Returns:
        Path: The directory holding the ``.yar`` rule files.
    """
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    for name, source in _RULES.items():
        (rules_dir / f"{name}.yar").write_text(source)
    return rules_dir


def _normalise(result: dict[str, list[str]]) -> dict[str, list[str]]:
    """
    Sort pattern lists so match sets compare regardless of engine ordering.

    Args:
        result (dict[str, list[str]]): A scan result.

    Returns:
        dict[str, list[str]]: The same result with each pattern list sorted.
    """
    return {rule: sorted(patterns) for rule, patterns in result.items()}


@pytest.mark.parametrize("sample", sorted(_SAMPLES))
def test_yara_matches_yara_python_reference(sample: str, tmp_path: Path) -> None:
    """
    The YARA-X path equals the yara-python reference on every sample.

    Args:
        sample (str): The payload under test.
        tmp_path (Path): Pytest temp directory for rules and the sample file.

    Returns:
        None
    """
    if not _engine_has_yara():
        pytest.skip("corebytes_engine exposes no YaraScanner yet (yara not ported)")

    analyzer = YaraAnalyzer(rules_dir=_rules_dir(tmp_path))
    sample_file = tmp_path / "sample.bin"
    sample_file.write_bytes(_SAMPLES[sample])

    reference = _normalise(analyzer._scan_python(sample_file))
    native = _normalise(analyzer._scan_rust(sample_file))

    assert native == reference


def test_bad_rule_is_skipped_on_both_paths(tmp_path: Path) -> None:
    """
    A malformed rule file is skipped, not fatal, on both engines.

    Args:
        tmp_path (Path): Pytest temp directory.

    Returns:
        None
    """
    if not _engine_has_yara():
        pytest.skip("corebytes_engine exposes no YaraScanner yet (yara not ported)")

    rules_dir = _rules_dir(tmp_path)
    # A rule referencing an undefined string never compiles.
    (rules_dir / "broken.yar").write_text("rule broken { condition: $missing }")
    sample_file = tmp_path / "sample.bin"
    sample_file.write_bytes(_SAMPLES["alpha"])

    # Each path skips the bad file and still matches the good rule.
    reference = YaraAnalyzer(rules_dir=rules_dir)
    native = YaraAnalyzer(rules_dir=rules_dir)
    assert _normalise(native._scan_rust(sample_file)) == _normalise(
        reference._scan_python(sample_file)
    )
    assert any("broken" in str(path) for path, _ in native.skipped)
