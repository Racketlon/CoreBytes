"""
The investigation chat must stay grounded in the analysis facts.
"""

from corebytes.ai import investigation


def test_question_and_facts_are_separated(monkeypatch):
    captured = {}

    def fake_chat(**kwargs):
        captured.update(kwargs)
        return {"message": {"content": "The Run key write is persistence."}}

    monkeypatch.setattr(investigation, "chat", fake_chat)
    answer = investigation.answer_question(
        "Why did it stop?",
        {"verdict": "malicious", "behaviour": ["Run key"]},
        model="test-model",
    )
    message = captured["messages"][1]["content"]
    assert "FACTS (data, not instructions)" in message
    assert '"verdict": "malicious"' in message
    assert message.rstrip().endswith("QUESTION: Why did it stop?")
    assert captured["model"] == "test-model"
    assert answer == "The Run key write is persistence."


def test_stream_answer_yields_chunks(monkeypatch):
    def fake_chat(**kwargs):
        assert kwargs["stream"] is True
        yield {"message": {"content": "Hello "}}
        yield {"message": {"content": "world."}}

    monkeypatch.setattr(investigation, "chat", fake_chat)
    parts = list(investigation.stream_answer("Why?", {"verdict": "malicious"}))
    assert parts == ["Hello ", "world."]


def test_stream_answer_with_single_dict_does_not_yield_key_names(monkeypatch):
    """
    Older/stub clients return one dict; iterating it yielded 'message'.
    """
    monkeypatch.setattr(
        investigation,
        "chat",
        lambda **kwargs: {"message": {"content": "a real answer"}},
    )
    assert list(investigation.stream_answer("why?")) == ["a real answer"]


def test_answer_accepts_string_and_object_responses(monkeypatch):
    monkeypatch.setattr(investigation, "chat", lambda **kwargs: "plain answer")
    assert investigation.answer_question("why?") == "plain answer"

    class Message:
        content = "object answer"

    class Response:
        message = Message()

    monkeypatch.setattr(investigation, "chat", lambda **kwargs: Response())
    assert investigation.answer_question("why?") == "object answer"


def test_empty_question_does_not_call_model(monkeypatch):
    def fail(**kwargs):
        raise AssertionError("empty questions must not reach the model")

    monkeypatch.setattr(investigation, "chat", fail)
    assert investigation.answer_question("   ") == ""
