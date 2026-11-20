"""
CLI listing for the shared analysis cache (the GUI Cache tab as a table).

This module deliberately avoids importing ``corebytes.gui``: the public
CLI bundle excludes it. It reads the same ``AnalysisCache`` the GUI uses,
so both views show identical files, SHA-256 keys, verdict state and stages.
"""

from rich.table import Table
from rich.text import Text

from corebytes.cli.context import console
from corebytes.core.analysis_cache import AnalysisCache


def list_cached() -> int:
    """
    Print every cached analysis result as a Rich table.

    Returns:
        int: 0 when the cache has entries, 1 when it is empty.

    """
    rows = []
    for digest, entry in AnalysisCache().entries().items():
        if not isinstance(entry, dict):
            continue
        rows.append(
            {
                "digest": str(digest),
                "file": str(entry.get("file") or ""),
                "size": int(entry.get("size") or 0),
                "analyzed_at": str(entry.get("analyzed_at") or ""),
                "stages": ", ".join(
                    str(stage) for stage in (entry.get("stages") or [])
                ),
                "blocked": bool(entry.get("blocked")),
            }
        )
    rows.sort(key=lambda row: row["analyzed_at"], reverse=True)

    if not rows:
        console.print(
            "[yellow]Analysis cache is empty. Analyse a file to add an entry.[/]"
        )
        return 1

    table = Table(title="CoreBytes analysis cache", border_style="magenta")
    table.add_column("File")
    table.add_column("SHA-256", no_wrap=True)
    table.add_column("Size", justify="right")
    table.add_column("Analysed")
    table.add_column("Stages")
    table.add_column("Blocked")
    for row in rows:
        digest = row["digest"]
        table.add_row(
            row["file"],
            digest[:16] + "…",
            f"{row['size']:,}",
            row["analyzed_at"],
            row["stages"],
            Text(
                "yes" if row["blocked"] else "no",
                style="red" if row["blocked"] else "green",
            ),
        )
    console.print(table)
    console.print(
        "[dim]full SHA-256 is the cache key; remove one from the GUI Cache tab[/]"
    )
    return 0
