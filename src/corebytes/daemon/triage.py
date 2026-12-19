"""Static-only triage of one file for the daemon.

The daemon reuses the exact shared services the CLI uses (CLAUDE.md invariant 6):
the ``Engine`` static stage and the ``cli.verdict`` rule. It **never detonates**
(invariant 2) and **never reaches the network** (invariant 10): the OSINT and
dynamic inputs to the verdict rule are passed as ``None``, so only local signals
(a YARA match, a document execution indicator) can flag a file. On any error it
fails closed to :attr:`Triage.NEEDS_ATTENTION` - never "clean".

A static-clean result means only that the local scanners found no red flags; it
is a *hint*, never proof of safety (the product promise is near-100 %
containment, never 100 %). The notification wording reflects that.
"""

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from corebytes.cli import verdict as verdict_rules
from corebytes.core.analysis_cache import AnalysisCache, hash_file
from corebytes.core.engine import Engine

# Substring that marks a "do not run" verdict sentence. The two verdict
# sentences are pinned by tests/cli/test_verdict.py; matching the shared phrase
# (rather than a copied literal) keeps the daemon in step if the wording is
# tuned. Only a trusted static scanner (YARA / document indicator) produces it
# here, since the daemon passes no OSINT or dynamic input (invariant 5).
_FLAGGED_MARKER = "not to run"


class Triage(Enum):
    """The outcome of triaging one file."""

    CLEAN = "clean"
    FLAGGED = "flagged"
    NEEDS_ATTENTION = "needs_attention"
    SKIPPED_LARGE = "skipped_large"
    ALREADY_ANALYSED = "already_analysed"


@dataclass(frozen=True)
class TriageResult:
    """The result of triaging one file.

    Attributes:
        path (Path): The file triaged.
        digest (str): Its SHA-256 hex digest ("" when it could not be hashed).
        size (int): Its size in bytes (0 when unknown).
        status (Triage): The outcome category.
        verdict (str): The verdict sentence from the shared rule, or a short
            explanation for the non-analysis outcomes.
    """

    path: Path
    digest: str
    size: int
    status: Triage
    verdict: str


def triage_file(
    path: Path,
    engine: Engine,
    cache: AnalysisCache,
    max_triage_bytes: int,
) -> TriageResult:
    """Run a static-only triage on one file.

    Summary:
        Hashes the file, skips it if it is too large or already in the shared
        analysis cache, otherwise runs the static stage and derives the verdict
        with the shared rule (no OSINT, no dynamic, no detonation). Fails closed
        to :attr:`Triage.NEEDS_ATTENTION` on a parse error or an engine error.

    Args:
        path (Path): The file to triage.
        engine (Engine): The shared analysis engine (its ``static_malware_
            analysis`` is used; no sandbox, no network).
        cache (AnalysisCache): The shared cache, read only, to skip files the
            pipeline has already analysed.
        max_triage_bytes (int): Files larger than this are not triaged inline.

    Returns:
        TriageResult: The outcome.

    Raises:
        OSError: If the file cannot be read to hash it (the caller skips the
            file - it likely vanished between the poll and this call).
    """
    digest, size = hash_file(path)

    if size > max_triage_bytes:
        return TriageResult(
            path, digest, size, Triage.SKIPPED_LARGE, "too large for inline triage"
        )

    # If the pipeline has already analysed these exact bytes, the user has seen
    # them - do not re-triage or re-notify (any stored entry counts; `want` is
    # empty so coverage never rejects it).
    if cache.get(digest, want=set()) is not None:
        return TriageResult(
            path, digest, size, Triage.ALREADY_ANALYSED, "already in the analysis cache"
        )

    # The static stage: local only. `ai=False` keeps the local model out of the
    # background service. A string return is the engine's own error channel.
    try:
        static_result = engine.static_malware_analysis(path, ai=False)
    except Exception as exc:  # defensive: a parser bug must not crash the daemon
        return TriageResult(
            path, digest, size, Triage.NEEDS_ATTENTION, f"analysis error: {exc}"
        )
    if not isinstance(static_result, list):
        return TriageResult(
            path, digest, size, Triage.NEEDS_ATTENTION, "analysis did not complete"
        )

    # The same verdict rule the CLI uses, with no network inputs: only a trusted
    # static scanner can flag the file (invariant 5); raw suspicion cannot.
    verdict = verdict_rules.required_verdict(None, None, static_result)
    status = Triage.FLAGGED if _FLAGGED_MARKER in verdict.lower() else Triage.CLEAN
    return TriageResult(path, digest, size, status, verdict)
