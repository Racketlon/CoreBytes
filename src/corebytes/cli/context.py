"""
CLI Context Module

Holds the objects every CLI module shares for one analysis run. The rich
console, the Ollama client and the analysis engine are created once here
and imported by the other modules, so all output goes through the same
console and the engine keeps its state (for example the captured sandbox
output) between stages.

`collected_data` gathers the plain facts each stage produced. It is the
only text handed to the AI for the long report.
"""

from rich.console import Console

from corebytes.ai.ai import AI
from corebytes.core.engine import Engine

ai = AI()
collected_data: list[str] = []
console = Console()
engine = Engine()
