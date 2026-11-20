"""
Tests for the CLI human-gate wrapper.
The gate itself lives in the PoC package; this module only turns a failed
challenge into a panel and an exit code, so the challenge function is
stubbed here.
"""

import corebytes.cli.access as access
from corebytes.cli.access import human_gate


class TestHumanGate:
    """
    Tests for human_gate.
    """

    def test_success_is_silent(self, capture, monkeypatch):
        """
        A passed challenge produces no output and no exit.
        """
        monkeypatch.setattr(access, "require_human", lambda: "")
        buffer = capture(access)
        assert human_gate() is None
        assert buffer.getvalue() == ""

    def test_failure_exits_with_denial(self, capture, monkeypatch):
        """
        A failed challenge shows the reason and exits with status 2.
        """

        def deny():
            raise access.HumanGateError("verification failed")

        monkeypatch.setattr(access, "require_human", deny)
        buffer = capture(access)

        try:
            human_gate()
            assert False, "expected SystemExit"
        except SystemExit as exc:
            assert exc.code == 2

        assert "verification failed" in buffer.getvalue()
