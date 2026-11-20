"""
AI Module

Provides Ollama-based chat interaction for generating threat
assessment reports. The Engine collects analysis data from all
stages and passes it to AI.chat(), which sends it to a local
Ollama model for natural-language summarisation.

Two report lengths exist:

* short (default) - a 2-3 sentence verdict a non-technical user can act on
  straight away, finished with the CoreBytes disclaimer. The model is small
  and chatty, so ``short_verdict()`` enforces the limit on the text that
  comes back instead of trusting the prompt alone.
* long - the full analyst report, requested with ``--long-ai``.
"""

import re

from ollama import ChatResponse, chat

from corebytes.config.configs import (
    AI_DISCLAIMER,
    AI_MODEL,
    AI_PROMPT_SHORT,
    AI_PROMPT_STATIC,
    AI_SHORT_MAX_CHARS,
    AI_SHORT_MAX_SENTENCES,
    AI_SHORT_MAX_TOKENS,
)

# Sentence break: a period/!/? followed by whitespace. Dotted indicators such
# as 192.168.56.1 have no space after the dot, so they stay in one sentence.
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")
# A disclaimer the model started but did not finish (it was cut off).
_PARTIAL_DISCLAIMER = re.compile(r"^\s*DISCLAIMER\b", re.IGNORECASE)


def short_verdict(
    text: str,
    *,
    max_sentences: int = AI_SHORT_MAX_SENTENCES,
    max_chars: int = AI_SHORT_MAX_CHARS,
    with_disclaimer: bool = True,
) -> str:
    """
    Cut a model answer down to the short verdict the user actually wants.

    Guarantees at most ``max_sentences`` verdict sentences, at most
    ``max_chars`` characters of verdict, a sentence-final full stop and -
    unless ``with_disclaimer`` is False - exactly one closing disclaimer.
    The disclaimer is switched off for reports about a file the sandbox
    already stopped: "check it again before you run it" no longer applies.
    Safe to run on an already-short verdict: the result does not change.

    Args:
        text (str): Raw model output.
        max_sentences (int): Sentence budget for the verdict.
        max_chars (int): Character budget for the verdict.
        with_disclaimer (bool): Attach the CoreBytes disclaimer sentence.

    Returns:
        str: The short verdict, never longer than the caps above.

    """
    flat = " ".join(str(text or "").split())
    if not flat:
        return AI_DISCLAIMER if with_disclaimer else ""

    if with_disclaimer and AI_DISCLAIMER in flat:
        # Disclaimer already there: cap the verdict that comes before it and
        # re-attach the canonical sentence, so it appears exactly once.
        head = flat[: flat.index(AI_DISCLAIMER)].strip()
        verdict = _cap(head, max_chars)
        return f"{verdict} {AI_DISCLAIMER}".strip()

    kept = _SENTENCE_SPLIT.split(flat)[:max_sentences]
    # A half-written disclaimer was cut off - the real one is appended below.
    kept = [s for s in kept if not _PARTIAL_DISCLAIMER.match(s)]
    verdict = _cap(" ".join(kept).strip(), max_chars)
    if with_disclaimer:
        verdict = f"{verdict} {AI_DISCLAIMER}".strip()
    return verdict


def _cap(verdict: str, max_chars: int = AI_SHORT_MAX_CHARS) -> str:
    """
    Apply the character cap, ending on a sentence or clause boundary.

    Args:
        verdict (str): The verdict text to trim.
        max_chars (int): Maximum length of the result.

    Returns:
        str: The trimmed verdict, always ending in ``.``, ``!`` or ``?``.

    """
    if not verdict:
        return ""
    if len(verdict) > max_chars:
        cut = verdict[:max_chars]
        for sep in (". ", "; ", ", ", " "):
            idx = cut.rfind(sep)
            if idx > max_chars // 2:
                cut = cut[:idx]
                break
        verdict = cut.rstrip(" ,;:-") + "."
    if verdict[-1] not in ".!?":
        verdict += "."
    return verdict


class AI:
    """
    Ollama chat wrapper for malware analysis reporting.

    Sends structured analysis data together with a system prompt
    to an Ollama model and returns the generated assessment.

    """

    def __init__(self, model: str = AI_MODEL) -> None:
        """
        Initialise the AI module with a model name.

        Args:
            model (str): Ollama model name (default from configs.AI_MODEL).

        """
        self.model = model

    def chat(self, data: list | str, verbose: bool = False) -> ChatResponse:
        """
        Send analysis data to the Ollama model for assessment.

        Args:
            data (list | str): Structured analysis results from the Engine pipeline.
            verbose (bool): True for the long analyst report (--long-ai),
                False (default) for the short 2-3 sentence verdict.

        Returns:
            ChatResponse: The Ollama response, with the model's assessment
                text in ``response["message"]["content"]``.

        """
        prompt = AI_PROMPT_STATIC if verbose else AI_PROMPT_SHORT
        options = {} if verbose else {"num_predict": AI_SHORT_MAX_TOKENS}
        response = chat(
            model=self.model,
            messages=[{"role": "user", "content": f"{prompt}\n\nDATA:{data}"}],
            options=options,
        )
        return response
