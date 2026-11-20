"""
Hybrid Analysis Module

Provides a client for the Hybrid Analysis (Falcon Sandbox) API.
Supports file submission, state polling, and report summary retrieval.

The Engine uses this for dynamic malware analysis when a file is
suspicious enough to warrant sandbox execution.
"""

import os
from pathlib import Path
from urllib.parse import urljoin

import requests

from corebytes.config.configs import HYBRID_ANALYSIS_BASE_URL


class HybridAnalysis:
    """
    Hybrid Analysis (Falcon Sandbox) API client.

    Wraps the REST API methods (submit, state, summary) behind
    a simple class interface.  The shared requests.Session handles
    authentication via the api-key header.

    """

    def __init__(self, api_key: str | None = None) -> None:
        """
        Initialise the session with the API key.

        The key is read from the environment at construction time so a
        GUI settings save (which updates os.environ) takes effect on the
        next analysis without restarting the long-lived GUI process.

        Args:
            api_key (str | None): Explicit key; defaults to the current
                HYBRID_ANALYSIS_API_KEY environment value.

        """
        key = (
            api_key if api_key is not None else os.getenv("HYBRID_ANALYSIS_API_KEY", "")
        )
        self._session = requests.Session()
        self._session.headers.update(
            {
                "api-key": key,
                "user-agent": "Falcon Sandbox",
            }
        )

    def _request(self, method: str, endpoint: str, **kwargs) -> dict | bytes:
        """
        Internal helper: send an HTTP request and return parsed JSON or raw bytes.

        Args:
            method (str): HTTP method (GET, POST, etc.).
            endpoint (str): API endpoint path (e.g. "submit/file").
            **kwargs (Any): Additional arguments passed to requests.Session.request().

        Returns:
            Parsed dict if the response is JSON, else raw bytes.

        """
        url = urljoin(HYBRID_ANALYSIS_BASE_URL, endpoint)
        response = self._session.request(method, url, **kwargs)
        if response.headers.get("Content-Type") == "application/json":
            return response.json()
        return response.content

    def submit_file(
        self,
        environment_id: int,
        file_path: Path,
        options: dict | None = None,
    ) -> dict | bytes:
        """
        Submit a file for analysis.

        Args:
            environment_id (int): Target sandbox environment ID (e.g. 140 for
                Windows 11 64 bit, 330 for Linux Ubuntu 24.04).
            file_path (Path): Path to the file to submit.
            options (dict | None): Optional API parameters. Refer to the Hybrid Analysis
                docs for available options.

        Returns:
            Parsed response (dict or bytes).

        """
        options = options or {}
        options["environment_id"] = environment_id
        file_path = Path(file_path)
        file_name = file_path.name
        with open(file_path, "rb") as f:
            return self._request(
                "POST", "submit/file", data=options, files={"file": (file_name, f)}
            )

    def report_id_state(self, job_id: str) -> dict:
        """
        Return state of a submission.

        Args:
            job_id (str): Submission identifier in format 'jobId' or 'sha256:environmentId'.

        Returns:
            Dict with submission state (e.g. {"state": "SUCCESS"}).

        """
        return self._request("GET", f"report/{job_id}/state")

    def report_id_summary(self, job_id: str) -> dict:
        """
        Return summary of a submission.

        Args:
            job_id (str): Submission identifier in format 'jobId' or 'sha256:environmentId'.

        Returns:
            Dict with threat score, verdict, AV detection, and signatures.

        """
        return self._request("GET", f"report/{job_id}/summary")
