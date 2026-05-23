"""
Engine Module
"""

import platform
import re
from pathlib import Path
from time import sleep

# DYNAMIC
from corebytes.analysis.dynamic.hybrid_analysis import HybridAnalysis
from corebytes.analysis.static.detect_os import DetectOS
from corebytes.analysis.static.ioc_extractor import IOCExtractor
from corebytes.analysis.static.pefile_analyzer import PEFileAnalyzer
from corebytes.analysis.static.yara_analyzer import YaraAnalyzer

# OSINT
from corebytes.osint.virustotal import VirusTotal

# Analysis
# STATIC
from corebytes.PoC.analysis.static.decoder_analyzer import DecoderAnalyzer
from corebytes.PoC.analysis.static.elf_analyzer import ELFAnalyzer

# Configs
from corebytes.PoC.config.configs import (
    HYBRID_ANALYSIS_CHECK_INTERVAL,
    HYBRID_ANALYSIS_ENVIRONMENTS,
    HYBRID_ANALYSIS_MAX_WAIT_TIME,
    THRESHOLD,
    Env,
)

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
        self.elf_analyzer = ELFAnalyzer(file_path=Path("None"))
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

    def _analyze_sections(
        self,
        file_path: Path,
        analyzer,
        yara_malicious: bool,
        status_callback=None,
        ai: bool = False,
    ):
        results = []
        yara_matches_analyzed = self.yara_analyzer.analyze(file_path)

        high_entropy_sections = list(
            analyzer.get_high_entropy_sections(threshold=THRESHOLD).keys()
        )

        total_sections = len(high_entropy_sections)

        for idx, section_name in enumerate(high_entropy_sections, 1):
            if status_callback:
                status_callback(
                    f"Decoding section {section_name} "
                    f"(high entropy, {idx}/{total_sections})"
                )
            encoded = analyzer.extract_section(section_name)
            if not isinstance(encoded, bytes):
                continue

            result = self.decoder_analyzer.decode(
                encoded,
                high_entropy=True,
                yara_matched=yara_malicious,
            )

            decoder_names = result.metadata.get("tried", [])
            fingerprints = result.metadata.get("encoders_detected", [])
            fingerprint_names = [f["name"] for f in fingerprints]

            decoded_data = (
                result.decoded_data
                if isinstance(result.decoded_data, bytes)
                else encoded
            )
            ioc = self.ioc_extractor.extract(decoded_data)

            results.append(
                [
                    f"High entropy section: {section_name}:\n"
                    f"[YARA: {yara_matches_analyzed}\n"
                    f"Decoders tried: {decoder_names}\n"
                    f"Fingerprints: {fingerprint_names}\n"
                    f"Decoded: {result.success}\n"
                    f"IoC: {ioc}]"
                ]
            )

        exe_sections = analyzer.get_executable_sections()
        exe_total = len(exe_sections)
        for exe_idx, section_name in enumerate(exe_sections, 1):
            if section_name in high_entropy_sections:
                continue
            if status_callback:
                status_callback(
                    f"Decoding section {section_name} "
                    f"(executable, {exe_idx}/{exe_total})"
                )
            encoded = analyzer.extract_section(section_name)
            if not isinstance(encoded, bytes) or len(encoded) < 16:
                continue
            result = self.decoder_analyzer.decode(
                encoded,
                high_entropy=False,
                yara_matched=yara_malicious,
            )
            if result.success or result.metadata.get("tried"):
                decoder_names = result.metadata.get("tried", [])
                fingerprints = result.metadata.get("encoders_detected", [])
                fingerprint_names = [f["name"] for f in fingerprints]
                decoded_data = (
                    result.decoded_data
                    if isinstance(result.decoded_data, bytes)
                    else encoded
                )
                ioc = self.ioc_extractor.extract(decoded_data)
                section_entropy = analyzer.sections[section_name].entropy
                results.append(
                    [
                        f"Executable section: {section_name} (entropy={section_entropy:.2f}):\n"
                        f"[YARA: {yara_matches_analyzed}\n"
                        f"Decoders tried: {decoder_names}\n"
                        f"Fingerprints: {fingerprint_names}\n"
                        f"Decoded: {result.success}\n"
                        f"IoC: {ioc}]"
                    ]
                )

        return results

    def static_malware_analysis(
        self, file_path: Path, ai: bool = False, status_callback=None
    ):
        results = []
        detected = self.detect_os.get_os_by_file(file_path, ai)
        results.append(detected)

        if status_callback:
            status_callback("Running YARA rules")
        yara_matches = self.yara_analyzer.analyze(file_path)
        yara_malicious = yara_matches.get("is_malicious", False)

        if detected[0] == "Windows":
            self.pefile_analyzer.file_path = file_path
            self.pefile_analyzer.parse()
            section_results = self._analyze_sections(
                file_path,
                self.pefile_analyzer,
                yara_malicious,
                status_callback=status_callback,
                ai=ai,
            )
            results.extend(section_results)
            return results[1:] if not ai else results

        elif detected[0] == "Linux":
            self.elf_analyzer.file_path = file_path
            self.elf_analyzer.parse()
            section_results = self._analyze_sections(
                file_path,
                self.elf_analyzer,
                yara_malicious,
                status_callback=status_callback,
                ai=ai,
            )
            results.extend(section_results)
            return results[1:] if not ai else results

        return results[1:] if not ai else results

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

                sleep(HYBRID_ANALYSIS_CHECK_INTERVAL)
                elapsed_time += HYBRID_ANALYSIS_CHECK_INTERVAL
        else:
            return ["No Internet"]
