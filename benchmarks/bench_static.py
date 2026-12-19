"""
Static-analyser benchmark harness.

Times the static analysers over the shared parity corpus and writes the numbers
to JSON, so the merge gate (CLAUDE.md §7) can compare a Rust port against the
Python baseline: "the static stage is measurably faster, and nothing measured
is slower."

Today it times the Python reference analysers only - that *is* the baseline a
later Rust run is compared against. Each ported analyser gets a second entry
here (e.g. ``entropy`` vs ``entropy_rust``) so the two are timed on identical
input. Run it with::

    uv run python benchmarks/bench_static.py --iterations 2000

Results go to ``benchmarks/results/`` (git-ignored - timings are machine
specific; commit only comparisons you draw from them, not the raw files).
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import pefile  # noqa: E402  (used by the PE benchmark twins)

# The corpus module lives beside the parity tests; make it importable whether
# this script is run from the repo root or elsewhere.
_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "tests" / "parity"))

import corpus  # noqa: E402  (path set above)

from corebytes.analysis.static.detect_os import DetectOS  # noqa: E402
from corebytes.analysis.static.elf_analyzer import ELFAnalyzer  # noqa: E402
from corebytes.analysis.static.entropy import Entropy  # noqa: E402
from corebytes.analysis.static.ioc_extractor import IOCExtractor  # noqa: E402
from corebytes.analysis.static.pefile_analyzer import PEFileAnalyzer  # noqa: E402
from corebytes.analysis.static.yara_analyzer import YaraAnalyzer  # noqa: E402

# One extractor instance reused across samples (compiles patterns once). Its
# pure-Python reference is the baseline; the engine-backed path is the twin.
_ioc = IOCExtractor()


def _bench_elf_python(data: bytes) -> object:
    """
    Parse an ELF sample via the LIEF reference (non-ELF input is skipped).

    Args:
        data (bytes): Candidate ELF bytes.

    Returns:
        object: The parsed section map, or None for non-ELF input.
    """
    if data[:4] != b"\x7fELF":
        return None
    analyzer = ELFAnalyzer()
    analyzer._parse_python(data)
    return analyzer.sections


def _bench_elf_rust(data: bytes) -> object:
    """
    Parse an ELF sample via the native engine (non-ELF input is skipped).

    Args:
        data (bytes): Candidate ELF bytes.

    Returns:
        object: The parsed section map, or None for non-ELF input.
    """
    if data[:4] != b"\x7fELF":
        return None
    analyzer = ELFAnalyzer()
    analyzer._parse_rust(data)
    return analyzer.sections


def _bench_pe_python(data: bytes) -> object:
    """
    Parse a PE sample via the pefile reference (unparseable input is skipped).

    Args:
        data (bytes): Candidate PE bytes.

    Returns:
        object: The parsed section map, or None for non-PE / unparseable input.
    """
    if data[:2] != b"MZ":
        return None
    analyzer = PEFileAnalyzer()
    try:
        analyzer._parse_python(data)
    except pefile.PEFormatError:
        return None
    return analyzer.sections


def _bench_pe_rust(data: bytes) -> object:
    """
    Parse a PE sample via the native engine (unparseable input is skipped).

    Args:
        data (bytes): Candidate PE bytes.

    Returns:
        object: The parsed section map, or None for non-PE / unparseable input.
    """
    if data[:2] != b"MZ":
        return None
    analyzer = PEFileAnalyzer()
    try:
        analyzer._parse_rust(data)
    except pefile.PEFormatError:
        return None
    return analyzer.sections


# One analyzer reused for YARA timing. Compiling ~1k rules is costly, so it is
# built lazily on first scan (and cached by the analyzer), keeping the other
# benchmarks fast when YARA is not timed.
_yara = YaraAnalyzer()


def _bench_yara_python(data: bytes) -> object:
    """
    Scan bytes with the yara-python reference.

    Args:
        data (bytes): The bytes to scan.

    Returns:
        object: The number of matching rules.
    """
    return len(_yara.rules.match(data=data))


def _bench_yara_rust(data: bytes) -> object:
    """
    Scan bytes with the native YARA-X engine.

    Args:
        data (bytes): The bytes to scan.

    Returns:
        object: The number of matching rules.
    """
    return len(_yara._scanner.scan(data))


# Registry of benchmarked analysers: a stable name mapped to a bytes -> result
# callable. A Rust port adds its own entry next to the Python one so the gate
# compares like with like on the same corpus.
# Each Python entry times the pure-Python *reference* (not the public method,
# which now dispatches to the engine) so it stays a true baseline for the Rust
# twin below.
ANALYSERS: dict[str, Callable[[bytes], object]] = {
    "entropy": Entropy()._shannon_entropy_python,
    "detect_os": DetectOS._detect_format_python,
    "ioc": lambda data: _ioc._extract_python(data, True),
    "elf": _bench_elf_python,
    "pe": _bench_pe_python,
    "yara": _bench_yara_python,
}

# Add each Rust port next to its Python reference when the engine is built, so
# the gate times both on the same corpus. Absent engine -> Python-only baseline.
try:
    from corebytes.analysis.rust_engine import load_engine  # noqa: E402

    _engine = load_engine()
    if hasattr(_engine, "shannon_entropy"):
        ANALYSERS["entropy_rust"] = _engine.shannon_entropy
    if hasattr(_engine, "detect_os_format"):
        ANALYSERS["detect_os_rust"] = _engine.detect_os_format
    # The engine-backed IoC path exists only when the scanner compiled.
    if _ioc._scanner is not None:
        ANALYSERS["ioc_rust"] = lambda data: _ioc.extract(data, True)
    if hasattr(_engine, "parse_elf"):
        ANALYSERS["elf_rust"] = _bench_elf_rust
    if hasattr(_engine, "parse_pe"):
        ANALYSERS["pe_rust"] = _bench_pe_rust
    if hasattr(_engine, "YaraScanner"):
        ANALYSERS["yara_rust"] = _bench_yara_rust
except Exception:
    # The engine is optional here; a missing or mismatched build just means the
    # harness reports the Python baseline alone (it never fails the run).
    pass


def _git_commit() -> str:
    """
    Return the current short git commit, or ``"unknown"`` off a checkout.

    Returns:
        str: The short commit hash, or ``"unknown"``.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(_REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return "unknown"


def _time_call(fn: Callable[[bytes], object], data: bytes, iterations: int) -> float:
    """
    Return the mean wall-clock nanoseconds for one ``fn(data)`` call.

    Args:
        fn (Callable[[bytes], object]): The analyser callable.
        data (bytes): The input blob.
        iterations (int): How many times to call it.

    Returns:
        float: Mean nanoseconds per call over ``iterations`` runs.
    """
    start = time.perf_counter_ns()
    for _ in range(iterations):
        fn(data)
    elapsed = time.perf_counter_ns() - start
    return elapsed / iterations


def run(iterations: int) -> dict:
    """
    Benchmark every registered analyser over every corpus sample.

    Args:
        iterations (int): Calls per (analyser, sample) pair.

    Returns:
        dict: A JSON-serialisable record with environment metadata and, per
        analyser and sample, the mean ns/call and MiB/s throughput.
    """
    samples = corpus.byte_samples()
    results: dict[str, dict[str, dict[str, float]]] = {}
    for analyser_name, fn in ANALYSERS.items():
        per_sample: dict[str, dict[str, float]] = {}
        for sample_name, data in samples.items():
            mean_ns = _time_call(fn, data, iterations)
            # Throughput is meaningless for the empty blob; report 0.0 there.
            mib_per_s = (
                (len(data) / (mean_ns / 1e9)) / (1024 * 1024)
                if mean_ns > 0 and data
                else 0.0
            )
            per_sample[sample_name] = {
                "bytes": len(data),
                "mean_ns": round(mean_ns, 2),
                "mib_per_s": round(mib_per_s, 2),
            }
        results[analyser_name] = per_sample
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "git_commit": _git_commit(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "iterations": iterations,
        "results": results,
    }


def main() -> None:
    """
    Parse arguments, run the benchmark, write JSON and print a short summary.

    Returns:
        None
    """
    parser = argparse.ArgumentParser(description="CoreBytes static benchmark")
    parser.add_argument(
        "--iterations",
        type=int,
        default=1000,
        help="calls per (analyser, sample) pair (default 1000)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output JSON path (default benchmarks/results/<timestamp>.json)",
    )
    args = parser.parse_args()

    record = run(args.iterations)

    results_dir = _REPO_ROOT / "benchmarks" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    stamp = record["timestamp"].replace(":", "").replace("-", "")
    out_path = args.out or (results_dir / f"bench-{stamp}.json")
    out_path.write_text(json.dumps(record, indent=2))
    # A stable pointer to the newest run, for quick diffs.
    (results_dir / "latest.json").write_text(json.dumps(record, indent=2))

    print(f"wrote {out_path}")
    for analyser_name, per_sample in record["results"].items():
        for sample_name, stats in per_sample.items():
            print(
                f"  {analyser_name:16} {sample_name:18} "
                f"{stats['mean_ns']:12.1f} ns  {stats['mib_per_s']:8.1f} MiB/s"
            )


if __name__ == "__main__":
    main()
