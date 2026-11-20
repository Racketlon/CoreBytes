"""
Tests for the human gate.
The gate blocks non-interactive runs, so the tests drive it with a fake
terminal whose answers are scripted and a seeded generator whose challenge
is known.
"""

import io
import random

import pytest

from corebytes.config.configs import (
    HUMAN_GATE_AMBIGUOUS,
    HUMAN_GATE_LENGTH,
    HUMAN_GATE_SPECIALS,
)
from corebytes.security.human_gate import (
    HumanGateError,
    _constant_time_eq,
    _is_tty,
    generate,
    require_human,
)


class FakeStdin(io.StringIO):
    """
    A StringIO that claims to be an interactive terminal.
    """

    def isatty(self) -> bool:
        return True


def _code(seed: int = 0) -> str:
    return generate(rng=random.Random(seed))


class TestGenerate:
    """
    Tests for generate.
    """

    def test_length(self):
        """
        The challenge is as long as requested.
        """
        assert len(generate(rng=random.Random(0))) == HUMAN_GATE_LENGTH
        assert len(generate(12, rng=random.Random(0))) == 12

    def test_one_symbol_from_each_class(self):
        """
        Every challenge holds a lower, an upper, a digit and a special.
        """
        for seed in range(50):
            code = generate(rng=random.Random(seed))
            assert any(c.islower() for c in code)
            assert any(c.isupper() for c in code)
            assert any(c.isdigit() for c in code)
            assert any(c in HUMAN_GATE_SPECIALS for c in code)

    def test_ambiguous_glyphs_never_appear(self):
        """
        Visually ambiguous glyphs are left out of the challenge.
        """
        for seed in range(50):
            code = generate(rng=random.Random(seed))
            assert not set(code) & set(HUMAN_GATE_AMBIGUOUS)

    def test_deterministic_with_a_seed(self):
        """
        The same seed yields the same challenge.
        """
        assert generate(rng=random.Random(7)) == generate(rng=random.Random(7))


class TestRequireHuman:
    """
    Tests for require_human.
    """

    def test_correct_answer_passes(self):
        """
        Typing the challenge back correctly returns it.
        """
        code = _code()
        stdout = io.StringIO()
        result = require_human(
            rng=random.Random(0),
            stdin=FakeStdin(code + "\n"),
            stdout=stdout,
        )
        assert result == code
        assert "verified" in stdout.getvalue()

    def test_wrong_then_correct(self):
        """
        A wrong answer costs an attempt but a later one still passes.
        """
        code = _code()
        stdout = io.StringIO()
        result = require_human(
            rng=random.Random(0),
            stdin=FakeStdin("nope\n" + code + "\n"),
            stdout=stdout,
        )
        assert result == code
        assert "incorrect" in stdout.getvalue()

    def test_exhausted_attempts_fail(self):
        """
        Running out of attempts raises.
        """
        with pytest.raises(HumanGateError):
            require_human(
                attempts=3,
                rng=random.Random(0),
                stdin=FakeStdin("a\nb\nc\n"),
                stdout=io.StringIO(),
            )

    def test_no_input_fails(self):
        """
        EOF before an answer raises rather than hanging.
        """
        with pytest.raises(HumanGateError):
            require_human(
                rng=random.Random(0),
                stdin=FakeStdin(""),
                stdout=io.StringIO(),
            )

    def test_non_tty_is_refused(self):
        """
        A non-interactive stdin is refused before any input is read.
        """
        with pytest.raises(HumanGateError):
            require_human(stdin=io.StringIO("x\n"), stdout=io.StringIO())


class TestHelpers:
    """
    Tests for the small helpers.
    """

    def test_is_tty_false_for_stringio(self):
        """
        A StringIO is not a terminal.
        """
        assert _is_tty(io.StringIO()) is False

    def test_constant_time_eq_true(self):
        """
        Equal strings compare equal.
        """
        assert _constant_time_eq("abc", "abc") is True

    def test_constant_time_eq_false(self):
        """
        Different strings and different lengths compare unequal.
        """
        assert _constant_time_eq("abc", "abd") is False
        assert _constant_time_eq("abc", "ab") is False
