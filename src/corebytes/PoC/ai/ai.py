"""
AI Module
"""

from ollama import ChatResponse, chat

from corebytes.PoC.config.configs import AI_MODEL, AI_PROMPT_STATIC


class AI:
    def __init__(self, model: str = AI_MODEL) -> None:
        self.model = model

    def chat(self, data) -> ChatResponse:
        """
        Send analysis data to the LLM.

        The system prompt (AI_PROMPT_STATIC) is sent as a 'system' role
        message so the model treats it as standing instructions rather
        than conversational input. The actual analysis DATA is sent as
        a separate 'user' role message.
        """
        response = chat(
            model=self.model,
            messages=[
                {"role": "system", "content": AI_PROMPT_STATIC},
                {"role": "user", "content": str(data)},
            ],
        )
        return response
