"""
Hashing Module
"""

import hashlib
from pathlib import Path


class Hashing:
    def __init__(self) -> None:
        pass

    def get_md5_hash(self, file_path: Path, block_size=4096) -> str:
        """
        Get the MD5 hash of a file that will be used for sending to the VirusTotal service.

        Args:
            file_path (str): The file path of the file to get its MD5 hash
            block_size (int, optional): Defines the internal block size of the hash algorithm in bytes. Defaults to 4096.

        Returns:
            str: The MD5 hash string of a file
        """
        md5_hash = hashlib.md5()
        with open(file_path, "rb") as file_obj:
            while chunk := file_obj.read(block_size):
                md5_hash.update(chunk)
        return md5_hash.hexdigest()

    def get_sha256_sum(self, file_path):
        """
        Get the SHA256 hash of a file that will be used for sending to the Hybrid Analysis service.

        Args:
            file_path (str): The file path of the file to get its SHA256 hash

        Returns:
            str: The SHA256 hash string of a file
        """
        with open(file_path, "rb", buffering=0) as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
