"""
Document Analyzer Module

Static inspection of document files — PDF, OOXML (docx/xlsx/pptx), legacy OLE
(doc/xls/ppt) and RTF — for the structural features malware hides in documents:
auto-run actions, embedded JavaScript, launch actions, VBA macros, DDE fields,
remote-template links and embedded OLE objects, plus any URLs/domains carried
in the file.

Everything this module reports is a **hint**, never a verdict (CLAUDE.md §2.5).
A macro or an ``/OpenAction`` is shown to the user and gives a later detonation
its context, exactly like an embedded endpoint — it does not, on its own, make a
file "malicious". The verdict still comes only from a YARA / VirusTotal / Hybrid
Analysis hit or an observed sandbox behaviour. YARA keeps scanning the document's
raw bytes upstream, so a real maldoc signature still moves the verdict through
the engine's trusted YARA marker; this module only adds the structural context
around it.

The slice is deliberately dependency-free: PDF is scanned pdfid-style over the
raw bytes, OOXML through the stdlib ``zipfile``, and OLE/RTF through a marker
scan. Deep VBA p-code decompilation (oletools) is a planned, opt-in extension;
until then a legacy-OLE macro signal is reported as low-confidence.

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
    DOCUMENT_MAX_SCAN_BYTES,
    OLE_VBA_MARKERS,
    OOXML_DDE_MARKERS,
    OOXML_EXTERNAL_TARGET_MODE,
    OOXML_MACRO_MEMBER,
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
        features, iocs, notes = dispatch[fmt](file_path)
        return {
            "format": fmt,
            "label": _FORMAT_LABELS[fmt],
            "features": features,
            "iocs": iocs,
            "notes": notes,
        }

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
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str]]:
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
            tuple: ``(features, iocs, notes)``.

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
        return features, iocs, notes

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
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str]]:
        """
        Inspect an OOXML package for macros, DDE, remote links and IoCs.

        Args:
            file_path (Path): Path to the docx/xlsx/pptx.

        Returns:
            tuple: ``(features, iocs, notes)``.

        """
        features: list[tuple[str, str]] = []
        notes: list[str] = []
        text = bytearray()
        external_targets: list[str] = []
        try:
            with zipfile.ZipFile(file_path) as zf:
                names = zf.namelist()
                # A vbaProject.bin member anywhere == the package carries VBA
                # macros; this is the unambiguous macro signal.
                if any(n.endswith(OOXML_MACRO_MEMBER) for n in names):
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
                        feat = ("DDE field", "DDE field (can run external commands)")
                        if feat not in features:
                            features.append(feat)
        except (zipfile.BadZipFile, OSError) as exc:
            notes.append(f"could not fully read the package: {exc}")

        if external_targets:
            shown = ", ".join(sorted(set(external_targets))[:5])
            features.append(("remote link", f"references external target(s): {shown}"))
        iocs = self.ioc_extractor.extract(bytes(text), structural=False)
        return features, iocs, notes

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
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str]]:
        """
        Scan a legacy OLE compound document for macro markers and IoCs.

        Without an OLE parser (oletools is a planned extension) this is a raw
        marker scan: it can say a document *appears to* carry VBA macros, but
        not decompile them, so the signal is reported as low-confidence.

        Args:
            file_path (Path): Path to the doc/xls/ppt.

        Returns:
            tuple: ``(features, iocs, notes)``.

        """
        data = self._read_capped(file_path)
        features: list[tuple[str, str]] = []
        if any(marker in data for marker in OLE_VBA_MARKERS):
            features.append(
                ("VBA macros", "appears to carry VBA macros (low confidence)")
            )
        notes = [
            "legacy OLE is scanned by markers only; deep macro analysis "
            "(oletools) is not yet enabled"
        ]
        iocs = self.ioc_extractor.extract(data, structural=False)
        return features, iocs, notes

    def _analyze_rtf(
        self, file_path: Path
    ) -> tuple[list[tuple[str, str]], IOCResult, list[str]]:
        """
        Scan an RTF for embedded-object markers and IoCs.

        Args:
            file_path (Path): Path to the RTF.

        Returns:
            tuple: ``(features, iocs, notes)``.

        """
        data = self._read_capped(file_path)
        features: list[tuple[str, str]] = []
        lowered = data.lower()
        for marker in RTF_OBJECT_MARKERS:
            if marker.encode("latin-1") in lowered:
                features.append((marker, "embedded OLE object (classic maldoc vector)"))
        iocs = self.ioc_extractor.extract(data, structural=False)
        return features, iocs, []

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
        high = any(marker in PDF_HIGH_INTEREST_TOKENS for marker, _ in features) or any(
            marker in ("VBA macros", "DDE field", "remote link", "embedded object")
            for marker, _ in features
        )
        heading = f"Document: {result['label']}"
        if high:
            heading += " [structural hints — context only, not a verdict]"
        feature_lines = (
            "\n".join(f"  - {marker}: {reason}" for marker, reason in features)
            or "  - no suspicious structural features seen"
        )
        notes = result.get("notes") or []
        note_line = ("\nNotes: " + "; ".join(notes)) if notes else ""
        panel = (
            f"{heading}:\n"
            f"Suspicious features:\n{feature_lines}\n"
            f"IoC: {iocs}{note_line}"
        )
        return [[panel]]
