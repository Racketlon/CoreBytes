"""
Hybrid Analysis Module
"""

from pathlib import Path
from urllib.parse import urljoin


import requests
from corebytes.config.configs import HYBRID_ANALYSIS_API_KEY, HYBRID_ANALYSIS_BASE_URL


class HybridAnalysis:
    def __init__(self, api_key: str = HYBRID_ANALYSIS_API_KEY):
        self._session = requests.Session()
        self._session.headers.update(
            {
                "api-key": api_key,
                "user-agent": "Falcon Sandbox",
            }
        )

    def _request(self, method: str, endpoint: str, **kwargs):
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
    ):
        """
        Submit a file for analysis

        Args:
            environment_id (int): Environment ID. Available environments ID: 330: 'Linux (Ubuntu 24.04, 64 bit)', 200: 'Android Static Analysis', 160: 'Windows 10 64 bit', 140: 'Windows 11 64 bit', 120: 'Windows 7 64 bit', 110: 'Windows 7 32 bit (HWP Support)', 100: 'Windows 7 32 bit'
            file_path (Path): File to submit
            options (dict | None, optional): Optional parameters. Refer to https://hybrid-analysis.com/docs/api/v2#/ for more. Defaults to None.

        Returns:
            Any: Output of submitted file
        """
        options = options or {}
        options["environment_id"] = environment_id
        file_path = Path(file_path)  # To be sure that file_path is Path
        file_name = file_path.name
        with open(file_path, "rb") as f:
            return self._request(
                "POST", "submit/file", data=options, files={"file": (file_name, f)}
            )

    def report_id_state(self, job_id: str):
        """
        Return state of a submission

        Args:
            job_id (str): Id in one of format: 'jobId' or 'sha256:environmentId'

        Returns:
            Any: State of a submission
        """
        return self._request("GET", f"report/{job_id}/state")

    def report_id_summary(self, job_id: str):
        """
        Return summary of a submission

        Args:
            job_id (str): Id in one of format: 'jobId' or 'sha256:environmentId'

        Returns:
            Any: Summary of a submission
        """
        return self._request("GET", f"report/{job_id}/summary")
