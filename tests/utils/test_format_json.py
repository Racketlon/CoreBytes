from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from src.corebytes.utils.json_formatter import JSONFormatter

# Initialize constants
console = Console()
file = Path(__file__).resolve().parent.parent.parent / "data" / "virustotal_output.json"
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
        for engine, res in sorted(categories[cat]):
            table.add_row(
                res["engine_name"],
                res.get("result", "N/A") or "-",
                res.get("engine_version", "-"),
            )
        console.print(table)
