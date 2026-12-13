# Static analysis: document inspection

`analysis/static/document_analyzer.py` — inspects document files (PDF, OOXML,
legacy OLE, RTF) for the structural tricks malware hides in documents, without
executing anything and without a heavy dependency.

Everything it reports is a **hint, never a verdict** (invariant §2.5). An
`/OpenAction`, embedded JavaScript, a VBA macro or a remote-template link is
shown to the analyst and gives a later detonation its context — exactly like an
embedded endpoint — but it never, on its own, makes a file "malicious". The
run/stop decision still comes only from a YARA / VirusTotal / Hybrid Analysis
hit or an observed sandbox behaviour. YARA keeps scanning the document's raw
bytes upstream in the engine, so a real maldoc signature still moves the verdict
through the engine's trusted YARA marker; this module only adds the structural
context around it.

## API

- `detect_format(path) -> "pdf" | "ooxml" | "ole" | "rtf" | None`
  Sniffs the leading bytes (`constants.py` magics). A ZIP counts as a document
  only when it is an OOXML package (`[Content_Types].xml` + a `word/`/`xl/`/`ppt/`
  tree). An unreadable or unrecognised file returns `None`, so the engine falls
  through to "unsupported file format", never to "safe".
- `analyze(path) -> {format, label, features, iocs, notes}`
  `features` is a list of `(marker, reason)` hint pairs; `iocs` is an
  `IOCResult` (URLs/domains reuse `IOCExtractor`); `notes` records scan limits.
- `finding_panels(result) -> list[list[str]]`
  Renders one engine-style panel so the verdict/brief/GUI read it like any other
  static finding.

## What each format surfaces

| Format | Signals (tunable in `configs.py`) |
|---|---|
| PDF | `PDF_SUSPICIOUS_TOKENS` counted pdfid-style over the raw bytes (`/OpenAction`, `/JS`, `/Launch`, `/EmbeddedFile`, `/URI`, `/ObjStm`, …); IoCs from raw bytes **and** best-effort Flate-decoded streams |
| OOXML | `vbaProject.bin` → VBA macros; `TargetMode="External"` → remote template/link; `DDEAUTO` → DDE command field; `embeddings/` → embedded OLE object |
| OLE (legacy) | raw `OLE_VBA_MARKERS` scan → "appears to carry VBA macros (low confidence)" |
| RTF | `RTF_OBJECT_MARKERS` (`\objdata`, `\objupdate`, …) → embedded OLE object |

## Honest limits

- PDF object streams (`/ObjStm`) can hide names/content from a raw scan — the
  panel says so rather than implying a quiet result is clean.
- Legacy OLE is a marker scan only; deep VBA p-code decompilation (`oletools`)
  is a planned, opt-in extension, so the OLE macro signal is low-confidence.
- Scanning is capped at `DOCUMENT_MAX_SCAN_BYTES` so a crafted huge document
  cannot exhaust memory; a truncated scan is noted.

## Caller

`core/engine.py` → `static_malware_analysis()` routes any non-PE/ELF file to
`analyze()` after YARA has run; a recognised document contributes its panel and
returns, otherwise the file is reported as unsupported.
