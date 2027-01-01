"""
CLI Cache View Module

Shows a stored analysis instead of re-running the pipeline when the file
bytes are identical to a previous run. The hash check and the cache itself
live in corebytes.core.analysis_cache; this module only renders the entry.
"""

from rich.panel import Panel
from rich.text import Text

from corebytes.cli.context import console


def show_cache_hit(entry: dict, digest: str, size: int) -> None:
    """
    Display a stored analysis instead of re-running the pipeline.

    Args:
        entry (dict): The cache entry to show.
        digest (str): The file's SHA-256 hash.
        size (int): The file size in bytes.

    """
    console.print(
        "[yellow]Skipping analysis - this file was already checked "
        f"(analysed {entry.get('analyzed_at', 'earlier')}), the bytes are "
        "identical, so the verdict still stands.[/]"
    )
    lines = [
        f"SHA-256: {digest}",
        f"Size: {size} bytes",
        f"File: {entry.get('file', '?')}",
        f"Analysed: {entry.get('analyzed_at', 'unknown')}",
        f"Stages covered: {', '.join(entry.get('stages') or [])}",
    ]
    if entry.get("osint"):
        lines.append(f"VirusTotal: {entry['osint']}")
    if entry.get("dynamic"):
        lines.append(f"Hybrid Analysis: {entry['dynamic']}")
    if entry.get("sandbox"):
        lines.append(f"Sandbox behaviour: {'; '.join(entry['sandbox'])}")
    lines.append(f"Static findings: {entry.get('static_count', 0)}")
    for title in (entry.get("static_titles") or [])[:6]:
        lines.append(f"  - {title}")

    console.print(
        Panel(
            Text("\n".join(lines)),
            title="Analysis cached - SHA-256 match",
            border_style="blue",
        )
    )
    if entry.get("blocked"):
        # A blocked entry is a standing safety refusal, not a cached
        # convenience: --no-cache deliberately does NOT override it (that would
        # let --no-cache --no-vt re-run a known-malicious file and overwrite the
        # block with a fresh "clean"; see pipeline.py). So never advise
        # --no-cache here - it is a no-op for a block, and telling a user who
        # just passed it to "use --no-cache" is the exact contradiction that
        # made this look like a bug. Name the only real way to re-analyse:
        # drop the entry from the cache.
        console.print(
            "[dim]This is a standing safety block, not a cache convenience; "
            "--no-cache does not override it. To re-analyse, remove this file "
            "from the cache (GUI Cache tab, or delete its entry in "
            "~/.corebytes/analysis-cache.json).[/]"
        )
    else:
        console.print(
            "[dim]Identical bytes give an identical verdict; scanning skipped. "
            "Use --no-cache to analyse again.[/]"
        )
