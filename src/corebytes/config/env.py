"""
Environment (.env) File Module

Loads API keys and environment variables from a `.env` file in the
project root so that secrets are never hard-coded in source files.
"""

import os
from pathlib import Path

from dotenv import load_dotenv


class Env:
    """
    .env file loader and accessor.
    """

    def __init__(self, base_dir: Path = Path(__file__).resolve().parent) -> None:
        """
        Load environment variables from the .env file.

        Searches for the .env file relative to this module's location
        (two directories up from config/ → project root).

        Args:
            base_dir (Path): Base directory to search for .env (default: project root).
        """
        self.env_path = base_dir / ".env"
        load_dotenv(dotenv_path=self.env_path)

    def get_env_key(self, key: str) -> str:
        """
        Get the value of an environment variable.

        Args:
            key (str): The variable name (e.g. "VIRUSTOTAL_API_KEY").

        Returns:
            The variable value as a string, or "None" if unset.
        """
        return str(os.getenv(key))
