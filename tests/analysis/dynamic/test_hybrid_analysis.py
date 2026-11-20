import time

from corebytes.analysis.dynamic.hybrid_analysis import HybridAnalysis
from corebytes.config.configs import (
    HYBRID_ANALYSIS_CHECK_INTERVAL,
    HYBRID_ANALYSIS_MAX_WAIT_TIME,
)

SHA256SUM = "d7508c8e945ca7bd6f98a82c401479c666de9fcf9376ff18b1954a32e307777e"
TEST_FILE_PATH = "/tmp/test.exe"
ENVIRONMENT_ID = 140


class TestHybridAnalysis:
    """
    Tests for HybridAnalysis class.
    """

    def test_submit_file(self):
        """
        Test file submission for analysis.
        """
        analyzer = HybridAnalysis()
        result = analyzer.submit_file(
            environment_id=ENVIRONMENT_ID,
            file_path=TEST_FILE_PATH,
        )
        assert "job_id" in result
        assert "submission_id" in result
        assert result["environment_id"] == ENVIRONMENT_ID

    def test_submit_and_wait_for_report(self):
        """
        Test submitting a file and waiting for the report.
        """
        analyzer = HybridAnalysis()

        submit_result = analyzer.submit_file(
            environment_id=ENVIRONMENT_ID,
            file_path=TEST_FILE_PATH,
        )
        print(submit_result)
        job_id = submit_result["job_id"]
        print(f"Submitted job_id: {job_id}")

        elapsed_time = 0

        while elapsed_time < HYBRID_ANALYSIS_MAX_WAIT_TIME:
            state_result = analyzer.report_id_state(job_id)
            state = state_result.get("state")
            print(f"Current state: {state}")

            if state == "SUCCESS":
                report_summary = analyzer.report_id_summary(job_id)
                print(f"Report summary: {report_summary}")
                assert report_summary is not None
                return

            if state == "ERROR":
                error = state_result.get("error", "Unknown error")
                print(f"Analysis error: {error}")
                assert False, f"Analysis failed: {error}"

            time.sleep(HYBRID_ANALYSIS_CHECK_INTERVAL)
            elapsed_time += HYBRID_ANALYSIS_CHECK_INTERVAL

        assert (
            False
        ), f"Timeout waiting for report after {HYBRID_ANALYSIS_MAX_WAIT_TIME} seconds"
