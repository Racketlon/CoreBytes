"""
Engine Module

Central orchestrator that owns the analysis objects the CLI pipeline
drives: OS detection, VirusTotal lookup, the static analysers and the
sandbox handler. The stage order and the caching decision live in
corebytes.cli.pipeline; the engine is the stage toolbox:

    OS Detection -> after the OSINT early stop
    VirusTotal   -> hit means stop and report
    Static
      +--> PE/ELF parsing
      +--> Entropy analysis (threshold from config)
      +--> YARA rule matching
      +--> Decoder detection + invocation
      +--> IoC extraction from decoded data
    Sandbox      -> resolved policy, then bwrap detonation
"""

import platform
import re
from collections.abc import Callable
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
from corebytes.analysis.static.document_analyzer import DocumentAnalyzer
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
from corebytes.config.constants import (
    STATIC_DOCUMENT_MARKER_KEY,
    STATIC_YARA_MARKER_KEY,
)

# OSINT
from corebytes.osint.virustotal import VirusTotal

# Sandbox
from corebytes.sandbox.handler import SandboxHandler
from corebytes.sandbox.result import SandboxResult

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
        """
        Initialize all analysis components.
        """
        self.decoder_analyzer = DecoderAnalyzer()
        self.detect_os = DetectOS()
        self.document_analyzer = DocumentAnalyzer()
        self.elf_analyzer = ELFAnalyzer()
        self.ioc_extractor = IOCExtractor()
        self.pefile_analyzer = PEFileAnalyzer()
        self.yara_analyzer = YaraAnalyzer()

        self.hybrid_analysis = HybridAnalysis()

        self.env = Env()

        self.last_sandbox_output: str = ""
        # The full SandboxResult of the last sandbox run, kept beside
        # the bare exit code so the CLI can report a monitor stop and a
        # policy timeout as two different endings. None until one runs.
        self.sandbox_result: SandboxResult | None = None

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

        if os_system == os_file:
            return [True, None]
        # An "Unknown" target is not a native executable at all (a document or
        # an unrecognised format), so the "supports X, not Y" wording would be
        # misleading - phrase it as "not a native <host> executable" instead.
        if not os_file or os_file == "Unknown":
            return [False, f"This file is not a native {os_system} executable"]
        return [False, f"File targets {os_file}, not {os_system}"]

    def osint(self, file_path: Path, ai: bool = False) -> list:
        # Ensure file exists before processing
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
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
                # A label without a family name is just the category plus
                # VT's separator dot ("trojan."); the dot is VT's format,
                # not a cut-off, but a half label reads broken and the
                # category line below carries the category anyway.
                threat_info = response_dict.get("popular_threat_classification", {})
                suggested_label = threat_info.get(
                    "suggested_threat_label", "unknown"
                ).rstrip(".")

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

    def _parse_error_finding(self, kind: str, exc: Exception) -> list[str]:
        """
        Build a visible finding for a structural parse that failed.

        Used when a PE/ELF parser raises after the YARA scan has already run, so
        the trusted YARA verdict and the OS entry are kept while only the
        structural facts are dropped (fail closed on structure, never on the
        detection; invariants 5, 8 & 9). The returned entry is plain free text:
        it is shown to the human and counted as a finding, but it carries no
        trusted marker, so it can never move the verdict on its own (§2.5).

        Args:
            kind (str): The format that could not be parsed, e.g. ``"ELF"`` or
                ``"PE"``.
            exc (Exception): The parser exception (its type and message are
                surfaced so the human can see why structural analysis stopped).

        Returns:
            list[str]: A ``[title, body]`` finding entry describing the gap.
        """
        return [
            f"{kind} structure unavailable",
            f"The {kind} parser could not read this file "
            f"({type(exc).__name__}: {exc}). The YARA scan and OS detection "
            f"still ran, but the structural analysis (sections, entropy, "
            f"decoders) was skipped. Treat this file with extra caution and "
            f"rely on the sandbox.",
        ]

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

        # Trusted, structured YARA verdict for this file. It is a dict element
        # (never a str), so the per-section strings that embed attacker-
        # controlled section names cannot forge or hide the match: the verdict,
        # the AI brief and the GUI card read maliciousness from here, not from
        # a regex over the free text. Placed right after the OS entry so it
        # survives the ``results[1:]`` slice on the non-AI path.
        results.append(
            {
                STATIC_YARA_MARKER_KEY: {
                    "is_malicious": bool(yara_malicious),
                    "threat_level": yara_matches.get("threat_level"),
                    "matched_rules": list(yara_matches.get("matched_rules") or []),
                }
            }
        )

        if detected[0] == "Windows":
            self.pefile_analyzer.file_path = file_path
            # A structural parse failure must never discard the trusted YARA
            # verdict already recorded above. The parser can raise on a
            # malformed PE; treating that as fail-closed means dropping only the
            # *structural* facts (sections, entropy, decoders), while the YARA
            # marker and OS entry are kept so a real detection still moves the
            # verdict (invariants 5, 8 & 9). Raw static suspicion still never
            # convicts on its own.
            try:
                self.pefile_analyzer.parse()
                section_results = self._analyze_sections(
                    file_path,
                    self.pefile_analyzer,
                    yara_malicious,
                )
            except Exception as exc:
                section_results = [self._parse_error_finding("PE", exc)]
            results.extend(section_results)
            return results[1:] if not ai else results

        if detected[0] == "Linux":
            data = Path(file_path).read_bytes()[:2]
            if data == b"#!":
                results.append("Unsupported file format")
                return results[1:] if not ai else results
            self.elf_analyzer.file_path = Path(file_path)
            # As with PE above: a malformed or big-endian ELF makes the parser
            # raise, but the YARA scan already ran. Keep its verdict and the OS
            # entry; drop only the structural facts (fail closed on structure,
            # never on the detection). This is the fix for real stripped-header
            # / malformed ELFs that goblin rejects but that still carry a YARA
            # match (§8 hardening, invariants 5 & 9).
            try:
                self.elf_analyzer.parse()
                section_results = self._analyze_sections(
                    file_path,
                    self.elf_analyzer,
                    yara_malicious,
                )
            except Exception as exc:
                section_results = [self._parse_error_finding("ELF", exc)]
            results.extend(section_results)
            return results[1:] if not ai else results

        # Not a PE/ELF: try the document inspector. YARA already ran above and
        # its trusted marker is in ``results``, so a real maldoc signature still
        # moves the verdict; the document panels only add structural context
        # (auto-actions, macros, remote links) and never a verdict of their own
        # (§2.5). A file that is no known document falls through to unsupported.
        document = self.document_analyzer.analyze(file_path)
        if document.get("format"):
            # Trusted, structured document verdict - a dict element, never free
            # text - so the verdict and the AI brief read a document's
            # maliciousness from here, and a crafted sample cannot forge or hide
            # it. It is True only on a high-confidence execution indicator found
            # in actionable context (a decompiled macro, a DDE field, or a PDF
            # launch/JS action), the same tier as a YARA hit; a mere structural
            # hint such as "has a macro" leaves it False (§2.5). Appended before
            # the panels so it survives the ``results[1:]`` slice on the
            # non-AI path.
            results.append(
                {
                    STATIC_DOCUMENT_MARKER_KEY: {
                        "is_malicious": bool(document.get("malicious")),
                        "indicators": list(document.get("indicators") or []),
                    }
                }
            )
            results.extend(self.document_analyzer.finding_panels(document))
            return results[1:] if not ai else results

        return ["Unsupported file format"]

    def dynamic_malware_analysis(
        self,
        file_path: Path,
        ai: bool = False,
        testing: bool = False,
        fixed_id: int = 140,
        progress: Callable[[int], None] | None = None,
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
            progress (Callable[[int], None] | None): Called with the
                elapsed seconds before every poll, so the CLI can show
                a live counter while the server-side job runs.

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

            # Poll for report completion with timeout. The job stays
            # alive on the Hybrid Analysis server during the whole wait.
            elapsed_time = 0

            while elapsed_time < HYBRID_ANALYSIS_MAX_WAIT_TIME:
                if progress:
                    progress(elapsed_time)
                state_result = self.hybrid_analysis.report_id_state(job_id)
                state = (
                    state_result.get("state")
                    if isinstance(state_result, dict)
                    else None
                )

                if state == "SUCCESS":
                    report_summary = self.hybrid_analysis.report_id_summary(job_id)
                    if not isinstance(report_summary, dict):
                        return ["Failed: Report is not an instance of `dict`"]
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
                    error_type = state_result.get("error_type")
                    error_msg = state_result.get("error")
                    return [f"Failed: {error_type}: {error_msg}"]

                sleep(HYBRID_ANALYSIS_CHECK_INTERVAL)
                elapsed_time += HYBRID_ANALYSIS_CHECK_INTERVAL

            sha256_sum = self.hashing.get_sha256_sum(file_path)
            return [
                f"Timeout; submit_result={submit_result}; job_id={job_id} Or check manually: https://hybrid-analysis.com/sample/{sha256_sum}"
            ]
        return ["No Internet"]

    def sandbox(
        self,
        file_path: Path,
        argv: list[str] | None = None,
        trace_consumer: Callable[[str], None] | None = None,
    ) -> int:
        """
        Detonate a file inside the platform sandbox and keep its output.

        The platform sandbox is resolved from the OS per-file given:
        DetectOS names the file (Linux ELF, Windows PE, ...), and the
        sandbox handler dispatches on exactly that name (monitor side
        dynamic, sandbox side one explicit platform branch). A file
        whose OS has no sandbox branch yet answers -2 instead of
        hardcoding Linux here.

        Args:
            file_path (Path): Path to the file to run.
            argv (list[str] | None): Arguments handed to the sample itself.
            trace_consumer (Callable[[str], None] | None): Called with every
                complete syscall trace line as it is observed (the
                --debug stream), or None to keep the trace internal.

        Returns:
            int: The sandbox result code. 0 means the program exited cleanly,
                a positive N is the program's exit status, a negative -N
                means the process was killed by signal N (POSIX), and -2
                answers "no sandbox for this file type yet".

        Raises:
            FileNotFoundError: If the sample does not exist.
            SandboxLaunchError: If no sandbox backend can start the program.

        """
        detected = self.detect_os.get_os_by_file(file_path)
        file_os = detected[0] if detected and detected[0] else "Unknown"
        sandbox_handler = SandboxHandler(file_os)
        code = sandbox_handler.run_sandbox(
            file_path=file_path, argv=argv, trace_consumer=trace_consumer
        )
        self.last_sandbox_output = sandbox_handler.last_output
        self.sandbox_result = getattr(sandbox_handler, "last_result", None)
        return code
