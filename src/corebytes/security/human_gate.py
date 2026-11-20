"""
CoreBytes Human Gate Module

An interactive challenge in front of the analysis pipeline. When the
network-facing stages are switched off (--no-vt / --no-ha), the run should
not be drivable by a script, so the gate demands a real terminal and a human
who types the generated challenge back. Without both, the run stops.

It is a gate, not a CAPTCHA service: a caller that allocates a pty and
scrapes the answer can still pass. Its job is to remove the trivial
non-interactive path an attacker - or an abused automation hook - would use
to drive CoreBytes unattended.
"""

import hmac
import random
import sys
from typing import TextIO

from corebytes.config.configs import (
    HUMAN_GATE_AMBIGUOUS,
    HUMAN_GATE_ATTEMPTS,
    HUMAN_GATE_LENGTH,
    HUMAN_GATE_SPECIALS,
)
from corebytes.config.constants import (
    HUMAN_GATE_DIGITS,
    HUMAN_GATE_LOWER,
    HUMAN_GATE_UPPER,
)

# Every symbol the challenge may use, minus the ambiguous glyphs.
_CHARACTERS = "".join(
    character
    for character in (
        HUMAN_GATE_LOWER + HUMAN_GATE_UPPER + HUMAN_GATE_DIGITS + HUMAN_GATE_SPECIALS
    )
    if character not in HUMAN_GATE_AMBIGUOUS
)


class HumanGateError(RuntimeError):
    """
    The gate was not satisfied: no terminal, a wrong answer or too many tries.
    """


def generate(length: int = HUMAN_GATE_LENGTH, rng: random.Random | None = None) -> str:
    """
    Build a challenge with one symbol from each character class.

    The challenge always contains a lowercase letter, an uppercase letter, a
    digit and a special character, so it cannot be guessed or passed by
    repeating a single symbol.

    Args:
        length (int): Number of symbols in the challenge.
        rng (random.Random | None): Source of randomness (default: a secure
            system generator).

    Returns:
        str: The challenge to display and check.

    """
    rng = rng or random.SystemRandom()
    mandatory = [
        _pick(HUMAN_GATE_LOWER, rng),
        _pick(HUMAN_GATE_UPPER, rng),
        _pick(HUMAN_GATE_DIGITS, rng),
        _pick(HUMAN_GATE_SPECIALS, rng),
    ]
    remaining = max(0, length - len(mandatory))
    symbols = mandatory + [rng.choice(_CHARACTERS) for _ in range(remaining)]
    rng.shuffle(symbols)
    return "".join(symbols)


def require_human(
    *,
    attempts: int = HUMAN_GATE_ATTEMPTS,
    length: int = HUMAN_GATE_LENGTH,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    rng: random.Random | None = None,
) -> str:
    """
    Block until a human types the generated challenge back correctly.

    Args:
        attempts (int): Number of tries before the gate fails.
        length (int): Number of symbols in the challenge.
        stdin (TextIO | None): Input stream (default: sys.stdin).
        stdout (TextIO | None): Output stream (default: sys.stdout).
        rng (random.Random | None): Source of randomness for the challenge.

    Returns:
        str: The challenge that was answered correctly.

    Raises:
        HumanGateError: If stdin is not a terminal, the answer is wrong too
            many times, or input ends before the challenge is answered.

    """
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout

    if not _is_tty(stdin):
        raise HumanGateError(
            "CoreBytes requires an interactive terminal; refusing to run "
            "non-interactively."
        )

    code = generate(length, rng)
    stdout.write(_render(code))
    stdout.write("Type the symbols exactly, then press Enter.\n")
    stdout.flush()

    remaining = max(1, attempts)
    while remaining > 0:
        stdout.write(f"[{remaining} attempt(s) left] > ")
        stdout.flush()
        try:
            answer = stdin.readline()
        except (EOFError, KeyboardInterrupt) as exc:
            raise HumanGateError("human verification aborted") from exc
        if answer == "":
            raise HumanGateError("human verification aborted (no input)")

        if _constant_time_eq(answer.strip(), code):
            stdout.write("verified.\n\n")
            stdout.flush()
            return code

        remaining -= 1
        stdout.write("incorrect.\n")
        stdout.flush()

    raise HumanGateError("human verification failed")


def _pick(pool: str, rng: random.Random) -> str:
    """
    Choose one symbol from a character class.

    Args:
        pool (str): The class to draw from (e.g. lowercase letters).
        rng (random.Random): Source of randomness.

    Returns:
        str: A symbol from the class, never a visually ambiguous glyph.

    """
    return rng.choice(
        [character for character in pool if character not in HUMAN_GATE_AMBIGUOUS]
    )


def _render(code: str) -> str:
    """
    Draw the challenge in a box so it stands out from other terminal output.

    Args:
        code (str): The challenge to display.

    Returns:
        str: The rendered box, ending in a newline.

    """
    rule = "-" * len(code)
    return (
        "\n"
        "┌" + "─" * (len(code) + 4) + "┐\n"
        f"│  {code}  │\n"
        f"│  {rule}  │\n"
        "└" + "─" * (len(code) + 4) + "┘\n"
    )


def _is_tty(stream: TextIO) -> bool:
    """
    Report whether a stream is a real terminal.

    A stream that cannot answer ``isatty`` (for example a captured buffer or
    a closed pipe) is not a terminal, so the gate must refuse to run.

    Args:
        stream (TextIO): The stream to test.

    Returns:
        bool: True only when the stream is a terminal.

    """
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _constant_time_eq(answer: str, code: str) -> bool:
    """
    Compare two strings without leaking where the first difference is.

    Args:
        answer (str): What the human typed.
        code (str): The generated challenge.

    Returns:
        bool: True when the two are equal.

    """
    return hmac.compare_digest(answer.encode("utf-8"), code.encode("utf-8"))
