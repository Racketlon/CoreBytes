from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from corebytes.utils.json_formatter import JSONFormatter


def test_virustotal():
    # Initialize constants
    console = Console()
    file = (
        Path(__file__).resolve().parent.parent.parent
        / "data"
        / "virustotal_output.json"
    )
    formatter = JSONFormatter()
    attributes, stats, results, file_type, file_hash, categories = (
        formatter.virustotal_format(file)
    )

    # Print received data from the formatter
    print(
        f"\nAttributes: {attributes}\n\nStats: {stats}\n\nResults: {results}\n\nFile type: {file_type}\n\nFile Hash: {file_hash}\n\nCategories: {categories}"
    )

    # Print the panel of file hash and type
    console.print(
        Panel(
            f"\n[bold]Hash:[/bold] {file_hash}\n[bold]Type:[/bold] {file_type}",
            title="File Info",
            expand=False,
        )
    )

    # Create a table for file detection of VirusTotal engines
    stats_table = Table(show_header=False, box=None, padding=(0, 2))
    stats_table.add_column(style="bold")
    stats_table.add_column()

    # Assign corresponding label with its desired color
    for label, count in stats.items():
        color = {
            "malicious": "red",
            "suspicious": "yellow",
            "undetected": "green",
            "harmless": "green",
            "timeout": "dim",
            "type-unsupported": "dim",
        }.get(label, "white")
        stats_table.add_row(f"[{color}]{label.capitalize()}[/{color}]", str(count))

    console.print(Panel(stats_table, title="Detection Summary", expand=False))

    # Print only malicious or suspicious categories
    for cat in ["malicious", "suspicious"]:
        if categories[cat]:
            table = Table(title=f"{cat.capitalize()} Detections", box=None)
            table.add_column("Engine", style="bold")
            table.add_column("Result", style="red" if cat == "malicious" else "yellow")
            table.add_column("Version")
            for _, res in sorted(categories[cat]):
                table.add_row(
                    res["engine_name"],
                    res.get("result", "N/A") or "-",
                    res.get("engine_version", "-"),
                )
            console.print(table)


def test_hybrid_analysis():
    # Initialize constants
    console = Console()
    file = (
        Path(__file__).resolve().parent.parent.parent
        / "data"
        / "hybrid_analysis_output.json"
    )
    formatter = JSONFormatter()
    av_detect, vx_family, threat_score, verdict, signatures = (
        formatter.hybrid_analysis_format(file)
    )
    # Print received data from the formatter
    print(
        f"\nAnti-Virus Detect: {av_detect}\n\nVirus Family: {vx_family}\n\nThreat score: {threat_score}\n\nVerdict: {verdict}\n\nSignatures: {signatures}"
    )

    # Print the panel of file hash and type
    console.print(
        Panel(
            f"\n[bold]Virus Family:[/bold] {vx_family}\n[bold]Threat Score:[/bold] {threat_score}",
            title="Virus Info",
            expand=False,
        )
    )

    # Print only malicious or suspicious categories
    table = Table(title="Signature Detections", box=None)
    table.add_column("Threat Level", style="bold")
    table.add_column(
        "Threat Level Human",
    )
    table.add_column("category")
    table.add_column("name")
    table.add_column("description")
    for signature in signatures:
        table.add_row(
            str(signature["threat_level"]),
            str(signature["threat_level_human"]),
            str(signature["category"]),
            str(signature["name"]),
            str(signature["description"]),
        )
    console.print(table)
