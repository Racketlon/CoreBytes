"""
Environment (.env) file Manipulation Module
"""

from pathlib import Path
import os

from dotenv import load_dotenv


class Env:
    """
    Env class
    This class used for manipulating with the .env file in the root folder
    """

    def __init__(
        self, base_dir: Path = Path(__file__).resolve().parent.parent.parent.parent
    ) -> None:
        """
        Basic configs for environment keys
        """
        # Define the path to the .env file two folders back from the current script
        self.env_path = base_dir / ".env"

        # Load the environment variables from the specific file
        load_dotenv(dotenv_path=self.env_path)

    def get_env_key(self, key: str) -> str:
        """
        Gets the value of an environment key

        Args:
            key (str): The searched key for env

        Returns:
            str: The value of the environment key
        """
        return str(os.getenv(key))
