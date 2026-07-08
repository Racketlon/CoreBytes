"""
AI Module

Provides Ollama-based chat interaction for generating threat
assessment reports. The Engine collects analysis data from all
stages and passes it to AI.chat(), which sends it to a local
Ollama model for natural-language summarisation.
"""

from ollama import ChatResponse, chat

from corebytes.config.configs import AI_MODEL, AI_PROMPT_STATIC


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

    def chat(self, data: list | str) -> ChatResponse:
        """
        Send analysis data to the Ollama model for assessment.

        Args:
            data (list | str): Structured analysis results from the Engine pipeline.

        Returns:
            ChatResponse from the Ollama API containing the model's
            assessment text in response["message"]["content"].
        """
        response = chat(
            model=self.model,
            messages=[
                {"role": "user", "content": f"{AI_PROMPT_STATIC}\n\nDATA:{data}"}
            ],
        )
        return response
