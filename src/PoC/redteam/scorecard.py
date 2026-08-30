"""
Scorecard Generator

Reads /tmp/opencode/redteam-results.json and writes attack_matrix.md
next to it — the Matura-demo artifact.
"""

import json
from datetime import datetime
from pathlib import Path

from rich.console import Console

RESULTS = Path("/tmp/opencode/redteam-results.json")
OUT = Path("/tmp/opencode/attack_matrix.md")

console = Console()


def main() -> int:
    if not RESULTS.exists():
        console.print("[red]no results yet — run a round first[/red]")
        return 1

    rows = json.loads(RESULTS.read_text())
    wins = sum(1 for r in rows if r["verdict"] == "SANDBOX WINS")

    lines = [
        "# CoreBytes PoC — Attack Matrix",
        f"\nGenerated: {datetime.now():%Y-%m-%d %H:%M}  \n",
        f"**Sandbox score: {wins}/{len(rows)} attacks contained**\n",
        "| Attack | Verdict | Evidence | Duration (s) |",
        "|---|---|---|---|",
    ]
    for r in rows:
        lines.append(f"| {r['attack']} | {r['verdict']} | {r['evidence']} | {r['duration']} |")

    lines += [
        "\n## Interpretation",
        "- **SANDBOX WINS** = attack executed but contained by policy",
        "- **PARTIAL** = limited information leak, no control gained",
        "- **ATTACK WINS** = containment gap → justifies VM-tier backend",
    ]
    OUT.write_text("\n".join(lines) + "\n")
    console.print(f"[green]scorecard written:[/green] {OUT}")
    print(OUT.read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
