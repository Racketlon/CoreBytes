"""
Environment (.env) File Module

Loads API keys and environment variables from a `.env` file so that secrets
are never hard-coded in source files.
"""

import os
from pathlib import Path

from dotenv import load_dotenv, set_key

from corebytes.config.constants import COREBYTES_USER_ENV


class Env:
    """
    .env file loader and accessor.

    """

    def __init__(self, base_dir: Path = Path(__file__).resolve().parent) -> None:
        """
        Load environment variables from a .env file.

        The user's home .env takes precedence (this is where --setup writes
        and where a packaged executable can persist secrets without writing
        into a temporary extraction directory). In a development checkout the
        module-local .env is still used as fallback.

        """
        local_env = base_dir / ".env"
        self.env_path = (
            COREBYTES_USER_ENV
            if COREBYTES_USER_ENV.exists() or not local_env.exists()
            else local_env
        )
        COREBYTES_USER_ENV.parent.mkdir(parents=True, exist_ok=True)
        if local_env.exists():
            load_dotenv(dotenv_path=local_env, override=False)
        if COREBYTES_USER_ENV.exists():
            load_dotenv(dotenv_path=COREBYTES_USER_ENV, override=True)

    def get_env_key(self, key: str) -> str:
        """
        Get the value of an environment variable.

        Args:
            key (str): The variable name (e.g. "VIRUSTOTAL_API_KEY").

        Returns:
            The variable value as a string, or "None" if unset.

        """
        return str(os.getenv(key))

    def set_env_key(self, key: str, value: str) -> None:
        """
        Persist an environment variable to the user's .env file.

        Args:
            key (str): The environment variable name.
            value (str): The secret value to store.

        """
        COREBYTES_USER_ENV.parent.mkdir(parents=True, exist_ok=True)
        COREBYTES_USER_ENV.touch(exist_ok=True)
        set_key(str(COREBYTES_USER_ENV), key, value)
        os.environ[key] = value
        self.env_path = COREBYTES_USER_ENV
