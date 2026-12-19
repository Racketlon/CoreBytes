#!/usr/bin/env python3
"""
Static-analysis benchmark / demo runner for CoreBytes.

Runs the *static* malware-analysis stage over a set of sample files and reports,
per file: size, static-analysis time, the computed verdict and the key static
findings (YARA, decoders, IoCs). It is a development/demo tool for seeing how the
native engine behaves on real inputs — "how fast is it, what did it find, what
verdict" — without the interactive run.

When the native (Rust) engine is present, it then runs the same stage a second
time with the engine forced off (pure-Python LIEF / yara-python / Python-decoder
reference) and prints a Python-vs-Rust comparison table: per sample the time on
each path, how much faster Rust is, and whether both paths produced identical
results (verdict + findings) — the §3.2 parity guarantee — ending with the
aggregate speed-up.

Safety. This never detonates and never touches the network: it calls only
``Engine.static_malware_analysis`` and the pure verdict rules. It therefore does
not go through — or bypass — the interactive human gate (CoreBytes refuses
headless *detonation* by design, CLAUDE.md invariant 2); it simply does not
detonate. The verdict shown is the static-only verdict (no OSINT, no sandbox), so
on its own it never reads "malicious" from raw static suspicion — only a trusted
YARA / document-execution signal moves it (invariant 5). Point it at your own
lab samples; nothing here writes to the repo.

Usage:
    uv run python scripts/bench_samples.py PATH [PATH ...] [--repeat N] [--json]

    PATH may be a file or a directory (recursed). Example:
        uv run python scripts/bench_samples.py ~/lab/exploits --repeat 3
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from rich.console import Console
from rich.table import Table

from corebytes.analysis import rust_engine
from corebytes.analysis.rust_engine import engine_available, load_engine
from corebytes.cli import verdict as verdict_rules
from corebytes.core.engine import Engine

console = Console()

# Every module that imports ``load_engine`` to pick the native path at analyser
# construction. Patching the name in each (plus the source module) before an
# ``Engine`` is built forces the whole static stage onto the pure-Python
# reference, so the same stage can be timed both ways for the comparison.
_ENGINE_CONSUMER_MODULES = (
    "corebytes.analysis.rust_engine",
    "corebytes.analysis.static.entropy",
    "corebytes.analysis.static.detect_os",
    "corebytes.analysis.static.elf_analyzer",
    "corebytes.analysis.static.pefile_analyzer",
    "corebytes.analysis.static.ioc_extractor",
    "corebytes.analysis.static.yara_analyzer",
    "corebytes.analysis.static.decoders.math_decoder",
    "corebytes.analysis.static.decoders.format_decoder",
)


def _iter_samples(paths: list[Path]) -> list[Path]:
    """
    Expand the given paths into a sorted list of sample files.

    Args:
        paths (list[Path]): Files or directories (directories are recursed).

    Returns:
        list[Path]: Every regular file found, sorted by path.
    """
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            out.extend(sorted(f for f in p.rglob("*") if f.is_file()))
        elif p.is_file():
            out.append(p)
        else:
            console.print(f"[yellow]skipping (not found): {p}[/]")
    return out


def _measure(engine: Engine, path: Path, repeat: int) -> dict:
    """
    Run static analysis on one file, timing the best of ``repeat`` runs.

    Args:
        engine (Engine): A warmed engine (YARA rules already compiled).
        path (Path): The sample file.
        repeat (int): How many times to run; the fastest run is reported, so
            one-off scheduling noise does not inflate the number.

    Returns:
        dict: ``{file, bytes, ms, verdict, findings}`` for the sample. On an
            analysis error the row carries ``error`` instead of findings.
    """
    size = path.stat().st_size
    best_ms = float("inf")
    result = None
    for _ in range(max(1, repeat)):
        start = time.perf_counter()
        try:
            result = engine.static_malware_analysis(path)
        except Exception as exc:  # a parser/decoder failure is data, not a crash
            return {
                "file": str(path),
                "bytes": size,
                "ms": None,
                "verdict": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "findings": [],
            }
        best_ms = min(best_ms, (time.perf_counter() - start) * 1000)

    # Static-only verdict: no OSINT, no sandbox evidence is passed in.
    verdict = verdict_rules.required_verdict(
        osint_result=None, dynamic_result=None, static_result=result
    )
    _, findings = verdict_rules.static_summary(result)
    return {
        "file": str(path),
        "bytes": size,
        "ms": round(best_ms, 2),
        "verdict": verdict,
        "findings": findings,
    }


def _print_table(rows: list[dict]) -> None:
    """
    Render the per-file results as a table.

    Args:
        rows (list[dict]): The measured rows from :func:`_measure`.

    Returns:
        None
    """
    table = Table(title="CoreBytes static-analysis benchmark", show_lines=False)
    table.add_column("sample", overflow="fold", max_width=36)
    table.add_column("KiB", justify="right")
    table.add_column("ms", justify="right")
    table.add_column("findings", justify="right")
    table.add_column("verdict / note", overflow="fold", max_width=40)

    for r in rows:
        name = Path(r["file"]).name
        kib = f"{r['bytes'] / 1024:.1f}"
        ms = "—" if r["ms"] is None else f"{r['ms']:.1f}"
        if "error" in r:
            note = f"[red]{r['error']}[/]"
            nfind = "—"
        else:
            # First sentence of the verdict keeps the row short.
            note = (r["verdict"] or "").split(". ")[0]
            nfind = str(len(r["findings"]))
        table.add_row(name, kib, ms, nfind, note)
    console.print(table)


@contextmanager
def _force_python_engine() -> Iterator[None]:
    """
    Temporarily force every static analyser onto the pure-Python path.

    Patches ``load_engine`` in each engine-consuming module to raise
    ``RustEngineUnavailable``, so an ``Engine`` built inside the context falls
    back to the LIEF / yara-python / Python-decoder reference. The originals are
    restored on exit; an analyser constructed inside keeps its Python handles
    afterwards (each captures its engine at ``__init__``), so the returned
    engine can be timed after the context closes.

    Yields:
        None
    """

    def _raise(*_args: object, **_kwargs: object) -> None:
        raise rust_engine.RustEngineUnavailable("forced Python path (benchmark)")

    patched: list[tuple[object, object]] = []
    for name in _ENGINE_CONSUMER_MODULES:
        try:
            module = importlib.import_module(name)
        except Exception:  # a missing optional module is simply not patched
            continue
        if hasattr(module, "load_engine"):
            patched.append((module, module.load_engine))
            module.load_engine = _raise  # type: ignore[attr-defined]
    try:
        yield
    finally:
        for module, original in patched:
            module.load_engine = original  # type: ignore[attr-defined]


def _results_signature(row: dict) -> tuple:
    """
    A comparable signature of a sample's result, for cross-engine equality.

    Two engines agree when they produce the same verdict and the same set of
    static findings (order-independent) - the parity guarantee the migration
    rule requires (CLAUDE.md §3.2).

    Args:
        row (dict): A measured row from :func:`_measure`.

    Returns:
        tuple: ``(verdict, sorted(findings))`` or an error marker.
    """
    if "error" in row:
        return ("error", row["error"])
    return (row["verdict"], tuple(sorted(row["findings"])))


def _measure_python(samples: list[Path], repeat: int) -> tuple[list[dict], float]:
    """
    Measure the same samples with the native engine forced off (Python path).

    Args:
        samples (list[Path]): The samples to analyse (same order as the Rust
            pass).
        repeat (int): Runs per file; the fastest is kept.

    Returns:
        tuple[list[dict], float]: The measured rows and the warm-up time (ms).
    """
    with _force_python_engine():
        engine = Engine()
        warm_start = time.perf_counter()
        try:
            engine.static_malware_analysis(samples[0])
        except Exception:  # warm-up only; real errors are captured per row
            pass
        warmup_ms = (time.perf_counter() - warm_start) * 1000
        rows = [_measure(engine, s, repeat) for s in samples]
    return rows, warmup_ms


def _print_comparison(
    rust_rows: list[dict],
    py_rows: list[dict],
    rust_warmup: float,
    py_warmup: float,
) -> None:
    """
    Render the Python-vs-Rust comparison table and its summary.

    One row per sample: the per-engine static-analysis time, how much faster
    Rust is, and whether both engines reached the same result. The result column
    headlines the *verdict* (the decision that matters: only a trusted YARA /
    document signal moves it, invariant 5) and flags, separately, when the
    supporting hint findings differ (``·hints≠``) - e.g. a ``.bss`` / NOBITS
    section one parser lists and the other does not; such differences never
    change the verdict. The summary gives the aggregate speed-up, the mean
    per-file speed-up, both warm-ups, and the verdict- and findings-agreement
    counts.

    Args:
        rust_rows (list[dict]): Rows measured with the native (Rust) engine.
        py_rows (list[dict]): Rows measured with the pure-Python engine, same
            samples in the same order.
        rust_warmup (float): Native-engine warm-up time (ms).
        py_warmup (float): Python-engine warm-up time (ms).

    Returns:
        None
    """
    table = Table(
        title="Static analysis — Python (LIEF / yara-python) vs Rust (native engine)",
        show_lines=False,
    )
    table.add_column("sample", overflow="fold", max_width=30)
    table.add_column("KiB", justify="right")
    table.add_column("Python ms", justify="right", style="yellow")
    table.add_column("Rust ms", justify="right", style="green")
    table.add_column("Rust speed-up", justify="right", style="bold")
    table.add_column("verdict (both engines)", overflow="fold", max_width=24)

    py_total = 0.0
    rust_total = 0.0
    speedups: list[float] = []
    verdict_agree = 0
    findings_agree = 0
    for rust, py in zip(rust_rows, py_rows):
        # The verdict is the decision; the findings are supporting hints.
        verdict_same = rust.get("verdict") == py.get("verdict")
        findings_same = _results_signature(rust) == _results_signature(py)
        if verdict_same:
            verdict_agree += 1
        if findings_same:
            findings_agree += 1
        # A short, shared label for what both engines decided.
        verdict = rust.get("verdict") or ""
        if "suggest not to run" in verdict:
            label = "flagged"
        elif verdict == "error":
            label = "error"
        else:
            label = "clean"
        if not verdict_same:
            result_cell = "[red]✗ verdict differs[/]"
        elif findings_same:
            result_cell = f"[green]✓ {label}[/]"
        else:
            # Same decision, only the hint findings differ (never verdict-moving).
            result_cell = f"[green]✓ {label}[/] [dim]·hints≠[/]"

        pm, rm = py["ms"], rust["ms"]
        if pm is None or rm is None or rm <= 0:
            speed_cell = "—"
        else:
            factor = pm / rm
            speedups.append(factor)
            py_total += pm
            rust_total += rm
            speed_cell = f"{factor:.1f}×"

        table.add_row(
            Path(rust["file"]).name,
            f"{rust['bytes'] / 1024:.1f}",
            "—" if pm is None else f"{pm:.1f}",
            "—" if rm is None else f"{rm:.1f}",
            speed_cell,
            result_cell,
        )

    console.print()
    console.print(table)
    if rust_total > 0:
        overall = py_total / rust_total  # weights larger files more
        mean = sum(speedups) / len(speedups)  # per-file average
        console.print(
            f"[bold green]Rust is {overall:.1f}× faster overall[/] "
            f"(Python {py_total:.0f} ms vs Rust {rust_total:.0f} ms across "
            f"{len(speedups)} files; mean per-file {mean:.1f}×).  "
            f"[dim]Warm-up: Python {py_warmup:.0f} ms, Rust {rust_warmup:.0f} ms.[/]"
        )
    n = len(rust_rows)
    verdict_style = "green" if verdict_agree == n else "red"
    console.print(
        f"[bold {verdict_style}]Verdicts identical on {verdict_agree}/{n} "
        f"samples[/] (the decision — only a trusted YARA/document signal moves "
        f"it).  [dim]Static hint findings identical on {findings_agree}/{n} "
        f"(remaining differences are non-verdict-moving, e.g. .bss/NOBITS "
        f"section hints).[/]"
    )


def main(argv: list[str] | None = None) -> int:
    """
    Parse arguments, run the benchmark and print the report.

    Args:
        argv (list[str] | None): Argument vector (defaults to ``sys.argv``).

    Returns:
        int: Process exit code (0 on success, 1 if no samples were found).
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path, help="sample files or dirs")
    parser.add_argument(
        "--repeat", type=int, default=1, help="runs per file; report the fastest"
    )
    parser.add_argument("--json", action="store_true", help="emit JSON, no table")
    args = parser.parse_args(argv)

    samples = _iter_samples(args.paths)
    if not samples:
        console.print("[red]No sample files found.[/]")
        return 1

    # Report which analysis path is active, and the engine version if present.
    rust_available = engine_available()
    if rust_available:
        info = load_engine().info()
        engine_note = (
            f"native engine present (v{info['engine_version']}, "
            f"schema {info['schema_version']})"
        )
    else:
        engine_note = "native engine NOT available — pure-Python fallback"

    engine = Engine()
    # Warm up: the first analysis compiles ~1k YARA rules (a one-time cost);
    # measuring it would swamp the per-file numbers, so pay it here and report
    # it separately. When the native engine is present this ``engine`` is the
    # Rust path; the Python path is measured separately below for the compare.
    warm_start = time.perf_counter()
    engine.static_malware_analysis(samples[0])
    warmup_ms = (time.perf_counter() - warm_start) * 1000

    rows = [_measure(engine, s, args.repeat) for s in samples]

    # Second pass on the pure-Python reference, only when a native engine is
    # present to compare it against (otherwise the first pass already was
    # Python). This is what powers the Python-vs-Rust table.
    py_rows: list[dict] | None = None
    py_warmup = 0.0
    if rust_available:
        py_rows, py_warmup = _measure_python(samples, args.repeat)

    if args.json:
        payload: dict = {
            "engine": engine_note,
            "warmup_ms": round(warmup_ms, 1),
            "results": rows,
        }
        if py_rows is not None:
            payload["comparison"] = {
                "python_warmup_ms": round(py_warmup, 1),
                "python_results": py_rows,
            }
        print(json.dumps(payload, indent=2))
        return 0

    console.print(f"[bold]{engine_note}[/]")
    console.print(
        f"[dim]one-time warmup (YARA rule compile + first file): "
        f"{warmup_ms:.0f} ms[/]"
    )
    _print_table(rows)

    timed = [r["ms"] for r in rows if r["ms"] is not None]
    if timed:
        console.print(
            f"[dim]{len(timed)} files · total {sum(timed):.0f} ms · "
            f"mean {sum(timed) / len(timed):.1f} ms · max {max(timed):.1f} ms[/]"
        )

    # The requested Python-vs-Rust comparison, at the end of the report.
    if py_rows is not None:
        _print_comparison(rows, py_rows, warmup_ms, py_warmup)
    else:
        console.print(
            "\n[dim]No native engine present — nothing to compare Python "
            "against. Build it with `maturin develop --release`.[/]"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
