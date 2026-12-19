# Static analysis: document inspection

`analysis/static/document_analyzer.py` — inspects document files (PDF, OOXML,
legacy OLE, RTF) for the tricks malware hides in documents, without executing
anything.

Most of what it reports is a **hint, never a verdict** (invariant §2.5). An
`/OpenAction`, embedded JavaScript, a plain VBA macro or a remote-template link
is shown to the analyst and gives a later detonation its context — exactly like
an embedded endpoint — but it never, on its own, makes a file "malicious".

There is one narrow, high-confidence exception, the same tier as a YARA hit: a
document **execution indicator**. When a decompiled VBA macro, a `DDEAUTO`
field, or a PDF launch/JS action carries a command/shell/script-runner token
that never appears in benign documents (`powershell`, `cmd.exe`,
`WScript.Shell`, `mshta`, …), `analyze()` sets `malicious=True`. The engine
turns that into a trusted `__document_verdict__` marker (a dict element the
sample cannot forge, mirroring the YARA marker) and `required_verdict` reads it
as a hard signal. The indicator set is `DOCUMENT_EXECUTION_INDICATORS` in
`configs.py`, and each format applies an **actionable-context gate** so a
document that merely *mentions* a tool name — with no macro, DDE or launch
action — is not flagged. YARA also keeps scanning the raw bytes upstream, so a
real maldoc signature still moves the verdict through the YARA marker too.

Office/OLE macros are decompiled with **oletools** (`olevba`) when it is
installed, so an execution string hidden in a compressed VBA stream is still
found; without oletools the module degrades to a raw marker scan and records a
note (it never crashes or falsely flags).

## Flow: hints vs. the trusted execution indicator

The document inspector is the **second of the two trusted static scanners** (the
other is YARA). Almost everything it surfaces is a hint shown for context; only a
command/shell token found in *actionable context* flips `malicious=True`, which
the engine turns into the trusted `__document_verdict__` marker.

```mermaid
flowchart TD
  F["file"] --> DF["detect_format(): pdf / ooxml / ole / rtf / None"]
  DF -->|None| UNS["unsupported file format (never 'safe')"]
  DF --> AN["analyze()"]
  AN --> HINTS["structural features (hints only):<br/>/OpenAction, macro present, remote template, embedded OLE"]
  AN --> GATE{"execution indicator in<br/>actionable context?"}
  GATE -->|"VBA macro / DDEAUTO / PDF launch+JS action"| MAL["malicious = True"]
  GATE -->|"mere mention, no action"| NOT["malicious = False"]
  HINTS --> PANEL["finding_panels() — shown, never decide alone"]
  MAL --> MK["engine attaches __document_verdict__<br/>(trusted dict, sample cannot forge)"]
  NOT --> PANEL
  MK --> VD["cli/verdict.py reads the marker — a decision"]
```

YARA keeps scanning the raw bytes upstream, so a real maldoc signature can also
move the verdict through the YARA marker even when the actionable-context gate
stays shut.

## API

- `detect_format(path) -> "pdf" | "ooxml" | "ole" | "rtf" | None`
  Sniffs the leading bytes (`constants.py` magics). A ZIP counts as a document
  only when it is an OOXML package (`[Content_Types].xml` + a `word/`/`xl/`/`ppt/`
  tree). An unreadable or unrecognised file returns `None`, so the engine falls
  through to "unsupported file format", never to "safe".
- `analyze(path) -> {format, label, features, iocs, notes, indicators, malicious}`
  `features` is a list of `(marker, reason)` hint pairs; `iocs` is an
  `IOCResult` (URLs/domains reuse `IOCExtractor`); `notes` records scan limits;
  `indicators` lists the execution indicators found in actionable context and
  `malicious` is True iff that list is non-empty.
- `finding_panels(result) -> list[list[str]]`
  Renders one engine-style panel so the verdict/brief/GUI read it like any other
  static finding.

## What each format surfaces

| Format | Signals (tunable in `configs.py`) |
|---|---|
| PDF | `PDF_SUSPICIOUS_TOKENS` counted pdfid-style over the raw bytes (`/OpenAction`, `/JS`, `/Launch`, `/EmbeddedFile`, `/URI`, `/ObjStm`, …); IoCs from raw bytes **and** best-effort Flate-decoded streams |
| OOXML | `vbaProject.bin` → VBA macros (decompiled via `olevba`); `TargetMode="External"` → remote template/link; `DDEAUTO` → DDE command field; `embeddings/` → embedded OLE object |
| OLE (legacy) | `olevba` decompiles the VBA; falls back to a raw `OLE_VBA_MARKERS` scan (low confidence) when oletools is missing or the file will not parse |
| RTF | `RTF_OBJECT_MARKERS` (`\objdata`, `\objupdate`, …) → embedded OLE object |

## Execution indicators → malicious

`DOCUMENT_EXECUTION_INDICATORS` (`configs.py`) are command/shell/script-runner
tokens (`powershell`, `cmd.exe`, `WScript.Shell`, `mshta`, `rundll32`,
`-EncodedCommand`, `FromBase64String`, …). They flip the document to malicious
only in actionable context, which the per-format gate enforces:

| Format | Actionable context |
|---|---|
| OOXML / OLE | the decompiled VBA macro source, or a `DDEAUTO` field |
| PDF | the PDF also carries a launch/JS/auto-exec action (`PDF_EXECUTION_ACTION_TOKENS`) |
| RTF | the RTF also carries an embedded object |

A document whose body merely names a tool — no macro, DDE, launch action or
embedded object — is **not** flagged, keeping false positives near zero.

## Honest limits

- PDF object streams (`/ObjStm`) can hide names/content from a raw scan — the
  panel says so rather than implying a quiet result is clean.
- Without `oletools` the macro path degrades to a presence-only marker scan and
  records a note; a compressed macro's execution string may then be missed.
- Scanning is capped at `DOCUMENT_MAX_SCAN_BYTES` so a crafted huge document
  cannot exhaust memory; a truncated scan is noted.

## Caller

`core/engine.py` → `static_malware_analysis()` routes any non-PE/ELF file to
`analyze()` after YARA has run; a recognised document contributes its panel and
a trusted `__document_verdict__` marker and returns, otherwise the file is
reported as unsupported.

**Related docs:** [`yara.md`](yara.md) (the other trusted static scanner),
[`../../core/engine.md`](../../core/engine.md) (where the marker is attached),
[`../../cli/verdict.md`](../../cli/verdict.md) (how the marker moves the verdict).
