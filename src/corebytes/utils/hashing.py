"""
Hashing Module

Provides file hashing utilities for VirusTotal (MD5) and Hybrid
Analysis (SHA256) lookups.  Both methods read the file in blocks
to handle large binaries without loading everything into memory.
"""

import hashlib
from pathlib import Path

from corebytes.config.constants import HASHING_MD5_BLOCK_SIZE


class Hashing:
    """
    File hashing helper.

    Engine calls get_md5_hash() before VirusTotal lookups and
    get_sha256_sum() before Hybrid Analysis submissions.

    """

    def __init__(self) -> None:
        pass

    def get_md5_hash(self, file_path: Path, block_size: int = None) -> str:
        """
        Get the MD5 hash of a file for VirusTotal lookups.

        Args:
            file_path (Path): The file to hash.
            block_size (int): Read chunk size in bytes (default 4096).

        Returns:
            MD5 hex digest string.

        """
        if block_size is None:
            block_size = HASHING_MD5_BLOCK_SIZE

        md5_hash = hashlib.md5()
        with open(file_path, "rb") as file_obj:
            # Read in fixed-size blocks to avoid loading the entire
            # file into memory for large binaries.
            while chunk := file_obj.read(block_size):
                md5_hash.update(chunk)
        return md5_hash.hexdigest()

    def get_sha256_sum(self, file_path: Path) -> str:
        """
        Get the SHA256 hash of a file for Hybrid Analysis submissions.

        Uses unbuffered I/O + file_digest for efficient single-pass
        hashing without allocating a large intermediate buffer.

        Args:
            file_path (Path): The file to hash.

        Returns:
            SHA256 hex digest string.

        """
        with open(file_path, "rb", buffering=0) as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
