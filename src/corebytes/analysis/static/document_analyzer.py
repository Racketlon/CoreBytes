"""
Document Analyzer Module

Static inspection of document files — PDF, OOXML (docx/xlsx/pptx), legacy OLE
(doc/xls/ppt) and RTF — for the structural features malware hides in documents:
auto-run actions, embedded JavaScript, launch actions, VBA macros, DDE fields,
remote-template links and embedded OLE objects, plus any URLs/domains carried
in the file.

Most of what this module reports is a **hint**, never a verdict (CLAUDE.md
§2.5): a macro or an ``/OpenAction`` is shown to the user and gives a later
detonation its context, exactly like an embedded endpoint — it does not, on its
own, make a file "malicious".

There is one narrow, high-confidence exception, the same tier as a YARA hit: a
document **execution indicator**. When a decompiled VBA macro, a DDE field, or a
PDF launch/JS action carries a command/shell/script-runner token that never
appears in benign documents (``powershell``, ``cmd.exe``, ``WScript.Shell``,
``mshta`` …), the analyzer reports the file as malicious. The engine turns that
into the trusted document marker and the verdict reads it like a YARA verdict.
The indicator set lives in ``configs.py`` (``DOCUMENT_EXECUTION_INDICATORS``),
and each format applies an actionable-context gate so that a document merely
*mentioning* a tool name — with no macro, DDE or launch action — is not flagged.

Office/OLE macros are decompiled with **oletools** (``olevba``) when it is
installed, which decompresses real VBA so an execution string hidden in a
compressed macro stream is still seen; if oletools is missing the module
degrades to a raw marker scan and records a note. PDF is scanned pdfid-style
over the raw bytes plus best-effort Flate-decoded streams, OOXML through the
stdlib ``zipfile``, and RTF through a marker scan.

Usage:
    analyzer = DocumentAnalyzer()
    if analyzer.detect_format(path):
        result = analyzer.analyze(path)
        panels = analyzer.finding_panels(result)
"""

import zipfile
import zlib
from pathlib import Path

from corebytes.analysis.static.ioc_extractor import IOCExtractor, IOCResult
from corebytes.config.configs import (
    DOCUMENT_EXECUTION_INDICATORS,
    DOCUMENT_MAX_SCAN_BYTES,
    OLE_VBA_MARKERS,
    OOXML_DDE_MARKERS,
    OOXML_EXTERNAL_TARGET_MODE,
    OOXML_MACRO_MEMBER,
    PDF_EXECUTION_ACTION_TOKENS,
    PDF_HIGH_INTEREST_TOKENS,
    PDF_SUSPICIOUS_TOKENS,
    RTF_OBJECT_MARKERS,
)
from corebytes.config.constants import (
    DOCUMENT_MAGIC_WINDOW,
    OLE_MAGIC,
    PDF_MAGIC,
    RTF_MAGIC,
    ZIP_MAGIC,
)

# Human labels for the detected formats, used in the report heading.
_FORMAT_LABELS = {
    "pdf": "PDF",
    "ooxml": "Office Open XML (docx/xlsx/pptx)",
    "ole": "legacy OLE document (doc/xls/ppt)",
    "rtf": "RTF",
}


class DocumentAnalyzer:
    """
    Dependency-free static inspector for document files.

    Detects the document format from its magic bytes and extracts
    structural hints (auto-actions, macros, embedded objects, remote
    links) plus URLs/domains. All output is advisory context for the
    human and the AI phrasing; it never sets a run/stop verdict.

    """

    def __init__(self) -> None:
        """
        Initialise the analyzer with an IoC extractor it reuses per file.
        """
        self.ioc_extractor = IOCExtractor()

    def detect_format(self, file_path: Path) -> str | None:
        """
        Identify the document format from the file's leading bytes.

        Args:
            file_path (Path): Path to the file to sniff.

        Returns:
            str | None: ``"pdf"``, ``"ooxml"``, ``"ole"`` or ``"rtf"`` for a
                recognised document, otherwise ``None`` (not a document, or
                unreadable — the caller then falls through to "unsupported",
                never to "safe").

        """
        try:
            head = Path(file_path).read_bytes()[:DOCUMENT_MAGIC_WINDOW]
        except OSError:
            # Unreadable file is "not a document" here; fail closed upstream.
            return None
        if head.lstrip().startswith(RTF_MAGIC):
            return "rtf"
        # A PDF header may legally sit a few bytes into the file, so search the
        # opening window rather than demanding it at offset 0.
        if PDF_MAGIC in head:
            return "pdf"
        if head.startswith(OLE_MAGIC):
            return "ole"
        if head.startswith(ZIP_MAGIC):
            # A ZIP is only a *document* when it is an OOXML package; a plain
            # archive is left for other handling.
            return "ooxml" if self._is_ooxml(file_path) else None
        return None

    @staticmethod
    def _is_ooxml(file_path: Path) -> bool:
        """
        Tell whether a ZIP archive is an OOXML package.

        Args:
            file_path (Path): Path to the ZIP to inspect.

        Returns:
            bool: True when the archive carries ``[Content_Types].xml`` and a
                recognised Office part tree (``word/``, ``xl/`` or ``ppt/``).

        """
        try:
            with zipfile.ZipFile(file_path) as zf:
                names = zf.namelist()
        except (zipfile.BadZipFile, OSError):
            return False
        if "[Content_Types].xml" not in names:
            return False
        return any(n.startswith(("word/", "xl/", "ppt/")) for n in names)

    def analyze(self, file_path: Path) -> dict:
        """
        Inspect a document and collect its structural hints and IoCs.

        Args:
            file_path (Path): Path to the document to inspect.

        Returns:
            dict: ``{"format", "label", "features", "iocs", "notes"}`` where
                ``features`` is a list of ``(marker, reason)`` hint pairs,
                ``iocs`` is an :class:`IOCResult`, and ``notes`` lists scan
                limitations. An unreadable or unrecognised file yields an empty
                feature/IoC set, never a maliciousness signal.

        """
        fmt = self.detect_format(file_path)
        empty = IOCResult([], [], [], [], [], [], [], [], [])
        if fmt is None:
            return {
                "format": None,
                "label": "unknown",
                "features": [],
                "iocs": empty,
                "notes": [],
            }
        dispatch = {
            "pdf": self._analyze_pdf,
            "ooxml": self._analyze_ooxml,
            "ole": self._analyze_ole,
            "rtf": self._analyze_rtf,
        }
        features, iocs, notes, indicators = dispatch[fmt](file_path)
        # A document is malicious only on a high-confidence execution indicator
        # found in actionable context (the per-format analyzers apply the gate
        # before returning any). Structural hints alone never set this (§2.5).
        return {
            "format": fmt,
            "label": _FORMAT_LABELS[fmt],
            "features": features,
            "iocs": iocs,
            "notes": notes,
            "indicators": indicators,
            "malicious": bool(indicators),
        }

    @staticmethod
    def _scan_execution_indicators(text: bytes) -> list[str]:
        """
        Return the execution indicators present in a block of document text.

        Matches :data:`DOCUMENT_EXECUTION_INDICATORS` case-insensitively as
        substrings. The caller decides whether the text is actionable context
        (a decompiled macro, a DDE field, a launch/JS action) before trusting a
        hit, so a benign mention is not enough on its own.

        Args:
            text (bytes): The text to scan (macro source, decoded stream, ...).

        Returns:
            list[str]: The matched indicators, in declaration order, no repeats.

        """
        lowered = text.lower()
        found: list[str] = []
        for indicator in DOCUMENT_EXECUTION_INDICATORS:
            if indicator.encode("latin-1") in lowered and indicator not in found:
                found.append(indicator)
        return found

    def _macro_execution_indicators(self, file_path: Path) -> tuple[list[str], str]:
        """
        Decompile VBA macros with oletools and scan the source for indicators.

        oletools' ``olevba`` decompresses the real macro source from an Office
        or legacy-OLE file, so an execution string hidden inside a compressed
        VBA stream — which a raw byte scan cannot see — is still found. When
        oletools is not installed the method returns no indicators and a note,
        so the scanner degrades safely instead of crashing or pretending the
        document is clean.

        Args:
            file_path (Path): Path to the Office/OLE document.

        Returns:
            tuple[list[str], str]: The matched execution indicators and a note
            (empty when oletools ran; a degradation note when it is missing or
            failed).

        """
        try:
            from oletools.olevba import VBA_Parser
        except ImportError:
            return [], (
                "oletools is not installed; macros were not decompiled, so an "
                "execution string hidden in a compressed macro may be missed"
            )
        source = bytearray()
        parser = None
        try:
            parser = VBA_Parser(str(file_path))
            if parser.detect_vba_macros():
                for _fname, _stream, _vba_name, vba_code in parser.extract_macros():
                    if vba_code and len(source) < DOCUMENT_MAX_SCAN_BYTES:
                        source += vba_code.encode("latin-1", "replace")
        except Exception as exc:  # olevba raises many parse-specific errors
            return [], f"macro decompilation failed: {exc}"
        finally:
            if parser is not None:
                parser.close()
        return self._scan_execution_indicators(bytes(source)), ""

    def _read_capped(self, file_path: Path) -> bytes:
        """
        Read a file up to the document scan cap.

        A crafted multi-gigabyte document must not exhaust memory during static
        inspection, so only the first :data:`DOCUMENT_MAX_SCAN_BYTES` are read.

        Args:
            file_path (Path): Path to the file to read.

        Returns:
            bytes: The capped file contents (empty on an unreadable file).

        """
        try:
            with open(file_path, "rb") as handle:
                return handle.read(DOCUMENT_MAX_SCAN_BYTES)
        except OSError:
            return b""

    def _analyze_pdf(
        self, file_path: Path
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str], list[str]]:
        """
        Scan a PDF for suspicious name tokens and carried IoCs (pdfid-style).

        The token count runs over the raw bytes, because a name like
        ``/JavaScript`` lives in the object dictionary (visible in the raw
        file) even when the stream body is compressed. IoCs are pulled from the
        raw bytes and, best-effort, from Flate-decoded streams, so a URL hidden
        inside a compressed content stream is still surfaced.

        Args:
            file_path (Path): Path to the PDF.

        Returns:
            tuple: ``(features, iocs, notes, indicators)``.

        """
        data = self._read_capped(file_path)
        features: list[tuple[str, str]] = []
        # pdfid-style raw token count. Report each token once with a count.
        for token, reason in PDF_SUSPICIOUS_TOKENS.items():
            count = data.count(token.encode("latin-1"))
            if count:
                suffix = f" (x{count})" if count > 1 else ""
                features.append((token, reason + suffix))

        text = bytearray(data)
        text += self._flate_decoded_streams(data)
        iocs = self.ioc_extractor.extract(bytes(text), structural=False)

        # Execution indicators flip a PDF to malicious only when the PDF also
        # carries a launch/JS/auto-exec action: that pairing does not occur in
        # a benign document, whereas a PDF that merely mentions "powershell" in
        # its body text has no such action and stays a non-finding.
        indicators: list[str] = []
        has_action = any(
            token.encode("latin-1") in data for token in PDF_EXECUTION_ACTION_TOKENS
        )
        if has_action:
            indicators = self._scan_execution_indicators(bytes(text))

        notes: list[str] = []
        if b"/ObjStm" in data:
            # Object streams can hold names/content this raw scan cannot see;
            # say so plainly rather than implying the quiet result is "clean".
            notes.append(
                "contains object streams; some content may be hidden from a "
                "static scan"
            )
        if len(data) >= DOCUMENT_MAX_SCAN_BYTES:
            notes.append(
                f"only the first {DOCUMENT_MAX_SCAN_BYTES // (1024 * 1024)} "
                "MiB were scanned"
            )
        return features, iocs, notes, indicators

    @staticmethod
    def _flate_decoded_streams(data: bytes) -> bytes:
        """
        Best-effort Flate-decode of a PDF's stream bodies.

        Walks ``stream``/``endstream`` pairs and tries to zlib-inflate each
        body, so URLs or script text hidden in compressed content streams can
        still be extracted. Bodies that are not Flate-encoded simply fail to
        inflate and are skipped; the total is bounded by the scan cap.

        Args:
            data (bytes): The raw (capped) PDF bytes.

        Returns:
            bytes: The concatenated successfully-inflated stream bodies.

        """
        out = bytearray()
        marker = b"stream"
        pos = 0
        while len(out) < DOCUMENT_MAX_SCAN_BYTES:
            start = data.find(marker, pos)
            if start == -1:
                break
            body_start = start + len(marker)
            # Skip the single EOL that the spec requires after "stream".
            if data[body_start : body_start + 2] == b"\r\n":
                body_start += 2
            elif data[body_start : body_start + 1] in (b"\n", b"\r"):
                body_start += 1
            end = data.find(b"endstream", body_start)
            if end == -1:
                break
            pos = end + len(b"endstream")
            try:
                out += zlib.decompress(data[body_start:end])
            except zlib.error:
                # Not a Flate stream (image, raw, other filter) — ignore it.
                continue
        return bytes(out)

    def _analyze_ooxml(
        self, file_path: Path
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str], list[str]]:
        """
        Inspect an OOXML package for macros, DDE, remote links and IoCs.

        Args:
            file_path (Path): Path to the docx/xlsx/pptx.

        Returns:
            tuple: ``(features, iocs, notes, indicators)``.

        """
        features: list[tuple[str, str]] = []
        notes: list[str] = []
        text = bytearray()
        external_targets: list[str] = []
        has_macros = False
        has_dde = False
        try:
            with zipfile.ZipFile(file_path) as zf:
                names = zf.namelist()
                # A vbaProject.bin member anywhere == the package carries VBA
                # macros; this is the unambiguous macro signal.
                if any(n.endswith(OOXML_MACRO_MEMBER) for n in names):
                    has_macros = True
                    features.append(("VBA macros", "the document carries VBA macros"))
                if any(
                    n.startswith(("word/embeddings/", "xl/embeddings/")) for n in names
                ):
                    features.append(
                        ("embedded object", "carries an embedded OLE object")
                    )
                for name in names:
                    # Bound the work: read the XML/rels parts, skip media blobs.
                    if not name.endswith((".xml", ".rels")):
                        continue
                    try:
                        part = zf.read(name)
                    except (zipfile.BadZipFile, OSError):
                        continue
                    if len(text) < DOCUMENT_MAX_SCAN_BYTES:
                        text += part
                    if name.endswith(".rels") and (
                        OOXML_EXTERNAL_TARGET_MODE.encode("utf-8") in part
                    ):
                        external_targets.extend(self._external_targets(part))
                    if any(m.encode("utf-8") in part for m in OOXML_DDE_MARKERS):
                        has_dde = True
                        feat = ("DDE field", "DDE field (can run external commands)")
                        if feat not in features:
                            features.append(feat)
        except (zipfile.BadZipFile, OSError) as exc:
            notes.append(f"could not fully read the package: {exc}")

        if external_targets:
            shown = ", ".join(sorted(set(external_targets))[:5])
            features.append(("remote link", f"references external target(s): {shown}"))
        iocs = self.ioc_extractor.extract(bytes(text), structural=False)

        # Execution indicators come from two actionable contexts: the
        # decompiled VBA macro source (via oletools), and a DDE field command
        # line. Both are places a benign document does not carry powershell /
        # cmd.exe, so an indicator there flips the document to malicious; the
        # plain document body is never scanned for indicators.
        indicators: list[str] = []
        if has_macros:
            macro_indicators, macro_note = self._macro_execution_indicators(file_path)
            indicators.extend(macro_indicators)
            if macro_note:
                notes.append(macro_note)
        if has_dde:
            for indicator in self._scan_execution_indicators(bytes(text)):
                if indicator not in indicators:
                    indicators.append(indicator)
        return features, iocs, notes, indicators

    @staticmethod
    def _external_targets(rels_xml: bytes) -> list[str]:
        """
        Pull ``Target="..."`` values from external relationships in a .rels part.

        Args:
            rels_xml (bytes): The raw bytes of a ``*.rels`` relationship part.

        Returns:
            list[str]: The external target strings (remote templates/links).

        """
        targets: list[str] = []
        text = rels_xml.decode("utf-8", "replace")
        # Only relationships flagged TargetMode="External" matter; split on the
        # relationship boundary and read the Target of each external one.
        for chunk in text.split("<Relationship"):
            if OOXML_EXTERNAL_TARGET_MODE not in chunk:
                continue
            marker = 'Target="'
            at = chunk.find(marker)
            if at == -1:
                continue
            end = chunk.find('"', at + len(marker))
            if end != -1:
                targets.append(chunk[at + len(marker) : end])
        return targets

    def _analyze_ole(
        self, file_path: Path
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str], list[str]]:
        """
        Scan a legacy OLE compound document for macros, execution IoCs and IoCs.

        Macros are decompiled with oletools (``olevba``) when it is installed,
        so an execution string inside a compressed VBA stream is found and the
        document is flagged malicious on it. Without oletools the method falls
        back to a raw marker scan (macro *presence* as a low-confidence hint)
        and records a degradation note.

        Args:
            file_path (Path): Path to the doc/xls/ppt.

        Returns:
            tuple: ``(features, iocs, notes, indicators)``.

        """
        data = self._read_capped(file_path)
        features: list[tuple[str, str]] = []
        notes: list[str] = []
        indicators: list[str] = []
        macro_indicators, macro_note = self._macro_execution_indicators(file_path)
        if macro_note:
            # oletools missing or failed: fall back to the raw marker scan so we
            # still surface *possible* macros, but say the confidence is low.
            if any(marker in data for marker in OLE_VBA_MARKERS):
                features.append(
                    ("VBA macros", "appears to carry VBA macros (low confidence)")
                )
            notes.append(macro_note)
        else:
            indicators.extend(macro_indicators)
            if any(marker in data for marker in OLE_VBA_MARKERS) or macro_indicators:
                features.append(("VBA macros", "the document carries VBA macros"))
        iocs = self.ioc_extractor.extract(data, structural=False)
        return features, iocs, notes, indicators

    def _analyze_rtf(
        self, file_path: Path
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str], list[str]]:
        """
        Scan an RTF for embedded-object markers, execution indicators and IoCs.

        Args:
            file_path (Path): Path to the RTF.

        Returns:
            tuple: ``(features, iocs, notes, indicators)``.

        """
        data = self._read_capped(file_path)
        features: list[tuple[str, str]] = []
        lowered = data.lower()
        has_object = False
        for marker in RTF_OBJECT_MARKERS:
            if marker.encode("latin-1") in lowered:
                has_object = True
                features.append((marker, "embedded OLE object (classic maldoc vector)"))
        iocs = self.ioc_extractor.extract(data, structural=False)
        # An execution indicator flips an RTF to malicious only when it also
        # carries an embedded object - the classic RTF maldoc shape - so prose
        # that merely names a tool is not flagged.
        indicators = self._scan_execution_indicators(data) if has_object else []
        return features, iocs, [], indicators

    def finding_panels(self, result: dict) -> list[list[str]]:
        """
        Turn an :meth:`analyze` result into engine-style finding panels.

        The engine's static result is a list of single-element string panels;
        this renders the document findings in that shape so the existing
        verdict/brief/GUI code reads them like any other static finding — as
        context, not as a verdict.

        Args:
            result (dict): The dict returned by :meth:`analyze`.

        Returns:
            list[list[str]]: Zero or one panel describing the document. Empty
                when the file is not a recognised document.

        """
        if not result.get("format"):
            return []
        features = result["features"]
        iocs = result["iocs"]
        indicators = result.get("indicators") or []
        high = any(marker in PDF_HIGH_INTEREST_TOKENS for marker, _ in features) or any(
            marker in ("VBA macros", "DDE field", "remote link", "embedded object")
            for marker, _ in features
        )
        heading = f"Document: {result['label']}"
        # An execution indicator is a verdict-moving signal, not a mere hint, so
        # the heading says so; structural-only findings stay labelled as context.
        if result.get("malicious"):
            heading += " [MALICIOUS — execution indicators in actionable context]"
        elif high:
            heading += " [structural hints — context only, not a verdict]"
        feature_lines = (
            "\n".join(f"  - {marker}: {reason}" for marker, reason in features)
            or "  - no suspicious structural features seen"
        )
        indicator_line = (
            "\nExecution indicators: " + ", ".join(indicators) if indicators else ""
        )
        notes = result.get("notes") or []
        note_line = ("\nNotes: " + "; ".join(notes)) if notes else ""
        panel = (
            f"{heading}:\n"
            f"Suspicious features:\n{feature_lines}{indicator_line}\n"
            f"IoC: {iocs}{note_line}"
        )
        return [[panel]]
