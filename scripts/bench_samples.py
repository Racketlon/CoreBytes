#!/usr/bin/env python3
"""
Static-analysis benchmark / demo runner for CoreBytes.

Runs the *static* malware-analysis stage over a set of sample files and reports,
per file: size, static-analysis time, the computed verdict and the key static
findings (YARA, decoders, IoCs). It is a development/demo tool for seeing how the
native engine behaves on real inputs — "how fast is it, what did it find, what
verdict" — without the interactive run.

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
import json
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.table import Table

from corebytes.analysis.rust_engine import engine_available, load_engine
from corebytes.cli import verdict as verdict_rules
from corebytes.core.engine import Engine

console = Console()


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
    if engine_available():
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
    # it separately.
    warm_start = time.perf_counter()
    engine.static_malware_analysis(samples[0])
    warmup_ms = (time.perf_counter() - warm_start) * 1000

    rows = [_measure(engine, s, args.repeat) for s in samples]

    if args.json:
        print(
            json.dumps(
                {
                    "engine": engine_note,
                    "warmup_ms": round(warmup_ms, 1),
                    "results": rows,
                },
                indent=2,
            )
        )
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
