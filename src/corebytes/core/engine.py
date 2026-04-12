"""
Engine Module
"""

from datetime import time
from pathlib import Path
import platform
import re

# Analysis
# STATIC
from corebytes.analysis.static.decoder_analyzer import DecoderAnalyzer
from corebytes.analysis.static.detect_os import DetectOS
from corebytes.analysis.static.ioc_extractor import IOCExtractor
from corebytes.analysis.static.pefile_analyzer import PEFileAnalyzer
from corebytes.analysis.static.yara_analyzer import YaraAnalyzer

# DYNAMIC
from corebytes.analysis.dynamic.hybrid_analysis import HybridAnalysis

# Configs
from corebytes.config.configs import (
    Env,
    HYBRID_ANALYSIS_CHECK_INTERVAL,
    HYBRID_ANALYSIS_ENVIRONMENTS,
    HYBRID_ANALYSIS_MAX_WAIT_TIME,
    THRESHOLD,
)

# OSINT
from corebytes.osint.virustotal import VirusTotal

# Utils
from corebytes.utils.hashing import Hashing
from corebytes.utils.json_formatter import JSONFormatter
from corebytes.utils.network import Network


class Engine:
    """
    An engine to put all functions together into one working
    machine for malwares
    """

    def __init__(self) -> None:
        self.decoder_analyzer = DecoderAnalyzer()
        self.detect_os = DetectOS()
        self.ioc_extractor = IOCExtractor()
        self.pefile_analyzer = PEFileAnalyzer()
        self.yara_analyzer = YaraAnalyzer()

        self.hybrid_analysis = HybridAnalysis()

        self.env = Env()

        self.virustotal = VirusTotal()

        self.hashing = Hashing()
        self.json_formatter = JSONFormatter()
        self.network = Network()

    def check_os_file_support(self, file_path: Path) -> list:
        # Get OS by system
        os_system = platform.system()

        # Get OS by file
        os_file = self.detect_os.get_os_by_file(file_path)[0]

        return (
            [True, None]
            if os_system == os_file
            else [False, f"File supports {os_file}, not {os_system}"]
        )

    def osint(self, file_path: Path, ai: bool = False) -> list:
        """
        Checks a file using VirusTotal whether the file is already known as a
        malicious file or if it's clean

        Args:
            file_path (Path): Path to file

        Returns:
            list: ["Clean", "None"] if it's clean else [suggested_label, top_category]
            Or ["Unknown", "unseen"] if file not in VirusTotal database
        """
        has_internet = self.network.check_internet()

        if has_internet:
            file_hash = self.hashing.get_md5_hash(file_path)
            response = self.virustotal.get_response(file_hash)

            # Handle case where file is not in VirusTotal database
            if "error" in response:
                if response["error"].get("code") == "NotFoundError":
                    return ["Unknown or Unseen"]
                return ["Error", response["error"].get("message", "unknown")]

            _, stats, _, file_type, file_hash, categories = (
                self.json_formatter.virustotal_format(str(response))
            )

            if int(stats["malicious"]) > 0 or int(stats["suspicious"]) > 0:
                detected_names = []

                # Extract the 'result' string from each engine's data
                # categories['malicious'] is a list of tuples: (EngineName, InfoDict)
                for _, info in categories["malicious"]:
                    result_string = info.get("result")
                    if result_string:
                        detected_names.append(result_string)

                # Find the "Family" name (e.g., PromptLock)
                # This joins all results and finds the most common word that isn't a generic type
                words = []
                for name in detected_names:
                    # Split by non-alphanumeric chars and filter out generic terms
                    parts = re.split(r"[^a-zA-Z0-9]", name)
                    generics = {
                        "Trojan",
                        "Win64",
                        "Win32",
                        "Ransom",
                        "Filecoder",
                        "Gen",
                        "Generic",
                        "Agent",
                        "malicious",
                    }
                    words.extend([p for p in parts if p and p not in generics])

                response_dict = response.get("data", {}).get("attributes", {})

                # Access the suggested classification directly
                threat_info = response_dict.get("popular_threat_classification", {})
                suggested_label = threat_info.get("suggested_threat_label", "unknown")

                # Top category (e.g., 'trojan')
                categories = threat_info.get("popular_threat_category", [])
                top_category = categories[0]["value"] if categories else "unknown"

                return (
                    [suggested_label, top_category]
                    if not ai
                    else [
                        stats,
                        file_type,
                        suggested_label,
                        top_category,
                    ]
                )

            return ["Clean"]
        else:
            return ["No Internet"]

    def static_malware_analysis(self, file_path: Path, ai: bool = False):
        """
        Perform static malware analysis on a file.

        Analyzes the file to detect encoded shellcode and attempts to decode it
        using available decoders. Currently supports Windows PE files.

        The analysis process:
            1. Detect the target OS from file metadata
            2. Extract sections with high entropy (indicates encoded content)
            3. For each high-entropy section:
                a. Try to detect the encoder type
                b. If encoder detected, attempt to decode
                c. Return the decoded result

        Args:
            file_path (Path): Path to the file to analyze

        Returns:
            DecoderResult: If decoding succeeds, returns the decoded data
            str: Error message if extraction, detection, or decoding fails
        """
        results = []
        detected = self.detect_os.get_os_by_file(file_path, ai)
        if detected[0] == "Windows":
            results.append(detected)
            self.pefile_analyzer.file_path = file_path
            yara_matches = self.yara_analyzer.analyze(file_path)
            high_entropy_sections = list(
                self.pefile_analyzer.get_high_entropy_sections(
                    threshold=THRESHOLD
                ).keys()
            )

            for high_entropy_section in high_entropy_sections:
                encoded = self.pefile_analyzer.extract_section(high_entropy_section)
                if not isinstance(encoded, bytes):
                    return f"Failed to extract shellcode section {high_entropy_section}"

                matches = self.decoder_analyzer.detect_encoder(encoded)
                found_match_bool = False
                found_match_list = []
                for match in matches:
                    if match["name"] in self.decoder_analyzer.list_decoders():
                        found_match_bool = True
                        found_match_list.append(match["name"])

                if found_match_bool:
                    result = self.decoder_analyzer.decode(encoded, found_match_list[0])
                else:
                    return f"Failed to decode for {high_entropy_section}"

                if isinstance(result.decoded_data, bytes):
                    ioc = self.ioc_extractor.extract(result.decoded_data)
                else:
                    ioc = "Failed to get IoC"

                results.append(
                    [
                        f"High entropy section: {high_entropy_section}:\n[YARA (file_path, threat_level, matched_rules, matched_patterns, total_matches, is_malicious): {yara_matches}\nMatch list of decoder for section: {found_match_list}\nIoC: {ioc}]"
                    ]
                )
            return results[1:] if not ai else results

        else:
            return "Unsupported Windows file"

    def dynamic_malware_analysis(
        self,
        file_path: Path,
        ai: bool = False,
        testing: bool = False,
        fixed_id: int = 140,
    ) -> list:
        has_internet = self.network.check_internet()

        if has_internet:
            # Get OS, release and architecture
            os_system = platform.system()
            release = platform.release()
            arch = platform.architecture()[0]

            if os_system == "Windows":
                environment_id = HYBRID_ANALYSIS_ENVIRONMENTS[
                    f"{os_system} {release} {arch}"
                ]
            elif os_system == "Linux":
                environment_id = HYBRID_ANALYSIS_ENVIRONMENTS[
                    "Linux (Ubuntu 24.04, 64bit)"
                ]
            else:
                return [f"Not supported for {os_system} {release} {arch}"]

            if testing:
                submit_result = self.hybrid_analysis.submit_file(
                    environment_id=fixed_id,
                    file_path=file_path,
                )
            else:
                submit_result = self.hybrid_analysis.submit_file(
                    environment_id=environment_id,
                    file_path=file_path,
                )
            job_id = submit_result["job_id"]
            print(f"Submitted job_id: {job_id}")

            elapsed_time = 0

            while elapsed_time < HYBRID_ANALYSIS_MAX_WAIT_TIME:
                state_result = self.hybrid_analysis.report_id_state(job_id)
                state = state_result.get("state")

                if state == "SUCCESS":
                    report_summary = self.hybrid_analysis.report_id_summary(job_id)
                    av_detect, vx_family, threat_score, verdict, signatures = (
                        self.json_formatter.hybrid_analysis_format(str(report_summary))
                    )
                    return (
                        [
                            f"Anti-Virus Detect: {av_detect}\nVirus Family: {vx_family}\nThreat Score: {threat_score}\nVerdict: {verdict}"
                        ]
                        if not ai
                        else [
                            f"Anti-Virus Detect: {av_detect}\nVirus Family: {vx_family}\nThreat Score: {threat_score}\nVerdict: {verdict}\nSignatures: {signatures}"
                        ]
                    )

                if state == "ERROR":
                    return ["Failed"]

                time.sleep(HYBRID_ANALYSIS_CHECK_INTERVAL)
                elapsed_time += HYBRID_ANALYSIS_CHECK_INTERVAL
        else:
            return ["No Internet"]
