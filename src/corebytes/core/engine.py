"""
Engine Module

Central orchestrator that coordinates all analysis stages into a single
pipeline. Each stage feeds into the next:

  File Input
    |
    +--> OS Compatibility Check (host OS vs file target OS)
    |
    +--> OSINT (VirusTotal hash lookup)
    |      If malicious found -> AI assessment -> Report
    |
    +--> Static Malware Analysis
    |      +--> PE/ELF parsing
    |      +--> Entropy analysis (threshold from config)
    |      +--> YARA rule matching
    |      +--> Decoder detection + invocation
    |      +--> IoC extraction from decoded data
    |
    +--> Dynamic Malware Analysis (Hybrid Analysis sandbox)
    |      Submit file -> poll for completion -> verdict
    |
    +--> AI Assessment (Ollama)
           Final report (2-3 sentences)
"""

import platform
import re
from pathlib import Path
from time import sleep
from typing import Any

# DYNAMIC
from corebytes.analysis.dynamic.hybrid_analysis import HybridAnalysis

# Analysis
# STATIC
from corebytes.analysis.static.decoder_analyzer import (
    MAX_DECODE_BYTES,
    DecoderAnalyzer,
)
from corebytes.analysis.static.detect_os import DetectOS
from corebytes.analysis.static.elf_analyzer import ELFAnalyzer
from corebytes.analysis.static.ioc_extractor import IOCExtractor
from corebytes.analysis.static.pefile_analyzer import PEFileAnalyzer
from corebytes.analysis.static.yara_analyzer import YaraAnalyzer

# Configs
from corebytes.config.configs import (
    HYBRID_ANALYSIS_CHECK_INTERVAL,
    HYBRID_ANALYSIS_ENVIRONMENTS,
    HYBRID_ANALYSIS_MAX_WAIT_TIME,
    THRESHOLD,
    VT_GENERIC_TERMS,
    Env,
)

# OSINT
from corebytes.osint.virustotal import VirusTotal

# Sandbox
from corebytes.sandbox.handler import SandboxHandler
from corebytes.sandbox.linux.sandbox import LINUX_SANDBOX_CONFIG_FOLDER

# Utils
from corebytes.utils.hashing import Hashing
from corebytes.utils.json_formatter import JSONFormatter
from corebytes.utils.network import Network


class Engine:
    """
    An engine to put all functions together into one working
    machine for malwares.

    Coordinates OS detection, VirusTotal lookups, YARA scanning,
    entropy analysis, decoder pipeline, IoC extraction and
    Hybrid Analysis sandboxing into a single analysis workflow.
    """

    def __init__(self) -> None:
        """Initialize all analysis components."""
        self.decoder_analyzer = DecoderAnalyzer()
        self.detect_os = DetectOS()
        self.elf_analyzer = ELFAnalyzer()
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
        """
        Verify the host OS matches the file's target OS.

        Args:
            file_path (Path): Path to the file to check.

        Returns:
            list: ``[True, None]`` when compatible, otherwise
                ``[False, error_message]`` naming the differing OS.
        """
        os_system = platform.system()
        os_file = self.detect_os.get_os_by_file(file_path)[0]

        return (
            [True, None]
            if os_system == os_file
            else [False, f"File supports {os_file}, not {os_system}"]
        )

    def osint(self, file_path: Path, ai: bool = False) -> list:
        """
        Check a file against VirusTotal's database.

        If the file has been seen before and classified as malicious,
        extracts the suggested threat label and top category.

        Args:
            file_path (Path): Path to the file to check.
            ai (bool): If True, returns additional stats for AI assessment.

        Returns:
            list: ``[suggested_label, top_category]`` if malicious,
                ``["Clean"]`` if clean, ``["Unknown or Unseen"]`` if not in
                the database, or ``["No Internet"]`` without connectivity.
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

                # Extract the 'result' string from each engine's detection data.
                # categories['malicious'] is a list of (EngineName, InfoDict) tuples.
                for _, info in categories["malicious"]:
                    result_string = info.get("result")
                    if result_string:
                        detected_names.append(result_string)

                # Extract family name by splitting each detection result
                # and filtering out generic classification terms.
                words = []
                for name in detected_names:
                    parts = re.split(r"[^a-zA-Z0-9]", name)
                    words.extend([p for p in parts if p and p not in VT_GENERIC_TERMS])

                response_dict = response.get("data", {}).get("attributes", {})

                # Access the suggested classification directly from VT's
                # popular_threat_classification field, which aggregates
                # all engine detections into a human-readable label.
                threat_info = response_dict.get("popular_threat_classification", {})
                suggested_label = threat_info.get("suggested_threat_label", "unknown")

                # Top category (e.g., 'trojan', 'ransomware')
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

        return ["No Internet"]

    def _decode_window_note(self, section_bytes: bytes) -> str:
        """
        Explain when only a prefix of a large section was decoded.

        Args:
            section_bytes (bytes): The raw section that was fed to the
                decoders.

        Returns:
            str: A note naming the decoded window, or an empty string when
                the whole section was decoded.
        """
        if len(section_bytes) <= MAX_DECODE_BYTES:
            return ""
        return (
            f"\nDecoded window: first {MAX_DECODE_BYTES // 1024} KiB of "
            f"{len(section_bytes) / (1024 * 1024):.1f} MiB section"
        )

    def _analyze_sections(
        self,
        file_path: Path,
        analyzer: Any,
        yara_malicious: bool,
    ) -> list:
        """
        Analyze PE/ELF sections for encoded content and extract IOCs.

        Processes both high-entropy sections (most likely encoded) and
        executable sections (may contain low-entropy encoded variants).

        For each section:
          1. Run all decoders (returns dict of decoder_name -> decoded bytes)
          2. IoC extractor tries every decoded version and returns the best
          3. Collect decoder names and IOC results

        Args:
            file_path (Path): Path to the file being analyzed.
            analyzer (Any): PEFileAnalyzer or ELFAnalyzer instance.
            yara_malicious (bool): Whether YARA rules matched.

        Returns:
            list: One single-element list per analysed section, carrying the
                section name, YARA result, successful decoders and IoCs.
        """
        results = []
        yara_matches_analyzed = self.yara_analyzer.analyze(file_path)

        # Cache executable section names for fast lookup later.
        exe_sections = analyzer.get_executable_sections()
        is_exe = exe_sections.__contains__

        # Phase 1: Process high-entropy sections.
        # These are the most likely to contain encoded shellcode.
        high_entropy_sections = list(
            analyzer.get_high_entropy_sections(threshold=THRESHOLD).keys()
        )

        # Iterate through each high-entropy section and attempt decoding.
        for section_name in high_entropy_sections:
            encoded = analyzer.extract_section(section_name)
            if not isinstance(encoded, bytes):
                continue

            versions = self.decoder_analyzer.decode(
                encoded,
                high_entropy=True,
                yara_matched=yara_malicious,
            )

            decoder_success = any(version is not None for version in versions.values())

            if decoder_success:
                # Count AF_INET (0x0200) markers in the raw section bytes.
                # Named executable sections (e.g. ".text", ".nltx") contain
                # compiled code where \x02\x00 can appear as x86 instruction
                # bytes (ADD AL,[RAX]) — hundreds of times in large binaries.
                # Non-executable sections or sections with very few matches
                # are likely real C2 data, not code artifacts.
                af_inet_count = encoded.count(b"\x02\x00")
                is_code_artifact = (
                    is_exe(section_name)
                    and section_name.startswith(".")
                    and af_inet_count > 10
                )
                if not is_code_artifact:
                    versions["raw"] = encoded
                ioc = self.ioc_extractor.extract_best(versions)
            else:
                # No decoder succeeded — raw bytes are just normal compiled
                # code, not encoded shellcode.  Scanning for socket structures
                # in raw code yields massive false positives (x86 instruction
                # bytes happen to match AF_INET patterns).  Extract heuristic
                # IOCs only (strings, APIs, file paths, commands).
                ioc = self.ioc_extractor.extract(encoded, structural=False)

            decoder_names = [
                k for k, v in versions.items() if v is not None and k != "raw"
            ]

            results.append(
                [
                    f"High entropy section: {section_name}: {self._decode_window_note(encoded)}\n[YARA: {yara_matches_analyzed}\nDecoders succeeded: {decoder_names}\nIoC: {ioc}]"
                ]
            )

        # Phase 2: Process executable sections not already analyzed.
        # These may contain low-entropy encoded variants that entropy
        # threshold missed but YARA or chance might catch.
        # Iterate through executable sections, skipping those already
        # handled as high-entropy.
        for section_name in exe_sections:
            if section_name in high_entropy_sections:
                continue
            encoded = analyzer.extract_section(section_name)
            if not isinstance(encoded, bytes) or len(encoded) < 16:
                continue

            versions = self.decoder_analyzer.decode(
                encoded,
                high_entropy=False,
                yara_matched=yara_malicious,
            )
            decoder_names = [k for k, v in versions.items() if v is not None]
            decoder_success = any(v is not None for v in versions.values())

            if decoder_names or yara_malicious:
                if decoder_success:
                    ioc = self.ioc_extractor.extract_best(versions)
                else:
                    ioc = self.ioc_extractor.extract(encoded, structural=False)
                section_entropy = analyzer.sections[section_name].entropy
                results.append(
                    [
                        f"Executable section: {section_name} (entropy={section_entropy:.2f}): {self._decode_window_note(encoded)}\n[YARA: {yara_matches_analyzed}\nDecoders succeeded: {decoder_names}\nIoC: {ioc}]"
                    ]
                )

        # Phase 3: plain data sections the entropy and executable passes
        # never visit. Configuration strings do not bother to hide: a
        # stageless meterpreter carries its C2 as "tcp://ip:port" in .data
        # at entropy ~1.6, far below every threshold. These panels look
        # for URL/endpoint strings only (no structures, no paths), so a
        # normal application's data section stays quiet.
        scanned = set(high_entropy_sections) | set(exe_sections)
        for section_name in analyzer.sections:
            if section_name in scanned:
                continue
            raw = analyzer.extract_section(section_name)
            if not isinstance(raw, bytes) or len(raw) < 16:
                continue
            ioc = self.ioc_extractor.extract(raw, structural=False)
            if ioc.urls or ioc.domains:
                results.append(
                    [
                        f"Plain data section: {section_name}:\n IoC: IOCResult(urls={ioc.urls}, domains={ioc.domains})"
                    ]
                )

        return results

    def static_malware_analysis(self, file_path: Path, ai: bool = False) -> list:
        """
        Perform static malware analysis on a file.

        Analyzes the file to detect encoded shellcode and attempts to
        decode it using available decoders. Supports Windows PE and
        Linux ELF files.

        The analysis process:
          1. Detect the target OS from file metadata
          2. Run YARA rules on the file
          3. For each high-entropy and executable section:
             a. Try to detect and decode the encoder
             b. Extract IOCs from the decoded data

        Args:
            file_path (Path): Path to the file to analyze.
            ai (bool): If True, includes raw data for AI assessment.

        Returns:
            list: Analysis results with section details, decoder info and
                IoCs. Empty when the file is not a supported format.
        """
        results = []
        detected = self.detect_os.get_os_by_file(file_path, ai)
        results.append(detected)

        yara_matches = self.yara_analyzer.analyze(file_path)
        yara_malicious = yara_matches.get("is_malicious", False)

        if detected[0] == "Windows":
            self.pefile_analyzer.file_path = file_path
            self.pefile_analyzer.parse()
            section_results = self._analyze_sections(
                file_path,
                self.pefile_analyzer,
                yara_malicious,
            )
            results.extend(section_results)
            return results[1:] if not ai else results

        if detected[0] == "Linux":
            self.elf_analyzer.file_path = Path(file_path)
            self.elf_analyzer.parse()
            section_results = self._analyze_sections(
                file_path,
                self.elf_analyzer,
                yara_malicious,
            )
            results.extend(section_results)
            return results[1:] if not ai else results

        return ["Unsupported file format"]

    def dynamic_malware_analysis(
        self,
        file_path: Path,
        ai: bool = False,
        testing: bool = False,
        fixed_id: int = 140,
    ) -> list | None:
        """
        Submit a file to Hybrid Analysis sandbox for dynamic analysis.

        Polls for completion and returns the verdict along with
        AV detection results, threat score, and malware family.

        Args:
            file_path (Path): Path to the file to submit.
            ai (bool): If True, includes signatures for AI assessment.
            testing (bool): If True, uses a fixed environment ID.
            fixed_id (int): Environment ID override for testing.

        Returns:
            list | None: Analysis results, or an error/timeout message.
        """
        has_internet = self.network.check_internet()

        if has_internet:
            # Determine the appropriate sandbox environment based on
            # the host system's OS, release, and architecture.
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
            if not isinstance(submit_result, dict):
                return ["Failed: Is not a dict"]
            job_id = submit_result.get("job_id")
            if not job_id:
                return [f"Failed: No job_id in result; submit_result={submit_result}"]

            # Poll for report completion with timeout.
            elapsed_time = 0

            while elapsed_time < HYBRID_ANALYSIS_MAX_WAIT_TIME:
                state_result = self.hybrid_analysis.report_id_state(job_id)
                state = (
                    state_result.get("state")
                    if isinstance(state_result, dict)
                    else None
                )

                if state == "SUCCESS":
                    report_summary = self.hybrid_analysis.report_id_summary(job_id)
                    if not isinstance(report_summary, dict):
                        return ["Failed"]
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

            return [f"Timeout; submit_result={submit_result}; job_id={job_id}"]
        return ["No Internet"]

    def sandbox(self, file_path: Path) -> int:
        sandbox_handler = SandboxHandler(LINUX_SANDBOX_CONFIG_FOLDER, "Linux")
        return sandbox_handler.run_sandbox(file_path=file_path)
