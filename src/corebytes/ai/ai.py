"""
AI Module
"""

from ollama import chat, ChatResponse

from corebytes.config.configs import AI_PROMPT_STATIC, AI_MODEL


class AI:
    def __init__(self, model: str = AI_MODEL) -> None:
        self.model = model

    def chat(self, data) -> ChatResponse:
        # Simple chat interaction
        response = chat(
            model=self.model,
            messages=[
                {"role": "user", "content": f"{AI_PROMPT_STATIC}\n\nDATA:{data}"}
            ],
        )
        return response
