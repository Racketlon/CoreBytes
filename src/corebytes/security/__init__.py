"""
CoreBytes Security Package

Self-contained security helpers used by the CLI. They live apart from the
sandbox package because they guard how CoreBytes itself is run, not what it
analyses. The package re-exports its public face so callers can import
``from corebytes.security import ...`` or reach the module directly - the
monitoring package follows the same layout.
"""

from corebytes.security.human_gate import HumanGateError, require_human

__all__ = [
    "HumanGateError",
    "require_human",
]
