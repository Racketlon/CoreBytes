# CLI: the verdict layer (`cli/verdict.py`)

The decision layer. Everything here is a pure function over stage results;
the sandbox and the model are callers, never owners.

## `required_verdict(osint, dynamic, static, sandbox_findings=None)`

Computes the two possible sentences:

- `"I suggest not to run this file."`
- `"You may run this file."`

Sources (any one is enough to flip to "not run"):

| Source | Trigger |
|---|---|
| VirusTotal | known-malicious/suspicious bucket detected |
| static | YARA entry `is_malicious: True` |
| dynamic | Hybrid Analysis `Anti-Virus Detect` > 0 **or a non-trivial `Verdict:` value** (`suspicious`, `malicious`, …); a `Timeout;` report is *not* a verdict value and flips nothing |
| sandbox | any finding from `sandbox_evidence` |

The philosophies encoded: scanner facts own the verdict; a *report* (like a
cloud-sandbox timeout) never counts as a scanner fact; behaviour evidence
and reputation are the only flags, and the user sees exactly which source
matched by the fields listed in the AI brief.

## `brief_for_short(path, osint, dynamic, static, required, findings=None)`

The fact list handed to the model in short mode:

- one line per channel — `Scanner result`, `Sandbox behaviour`,
  `VirusTotal`, `Hybrid Analysis`, `YARA verdict`;
- **`Embedded endpoint(s): ...`** — `re.findall(IOC_ENDPOINT_PATTERN)`
  (deduped, first 3 shown) over the static text. A plain fact, never a
  finding: a legitimate update checker and a C2 beacon both produce it, the
  sandbox detonation tells them apart;
- `Possible indicators: ...` (only when flagged) with capped indicator
  lists, or the explicit `ignored (only background noise; nothing flagged)`
  line so the model cannot dramatise decode noise;
- ends with `Required verdict: <sentence>` — the scanner decision rides in
  the data as text, Rule 4 of the AI prompt tells the model to copy it word
  for word.

## `apply_required_verdict(text, required, name, findings, with_disclaimer)`

The last guardrail, after `ai.short_verdict` capped the prose: it strips any
verdict sentence the model wrote in place (`_VERDICT_SENTENCE` regex),
repairs a missing file name, and injects the required sentence verbatim.
This is what makes "gemma3:1b calls a reverse shell 'You may run this
file'" impossible to ship: the model gets one rewrite pass, the scanner
sentence wins.

## `sandbox_evidence(output)`

Plain-language findings from the raw monitored output, by reading the
`[sandbox] signal: <reason>` markers the run loop appends at kill time —
the exact reasons the syscall table scanned on the strace stream. Zero
interpretation, zero politeness: what was seen is what is reported (and
what decides the cache's `blocked` flag). Everything the *sample printed*
is deliberately not evidence: printed content is sample-controlled text.

## `display_static_finding(text)` — the display-side noise collapse

The engine hands complete results; the *display* decides readability:

1. if the first line starts with one of `IOC_NOISE_SECTION_PREFIXES`
   (`.debug_`, `.strtab`, `.symtab`, `.shstrtab`, `.comment`, `.note.`) →
   collapse the `IOCResult(...)` block into a count summary
   (`suppressed: N IPs, ...` — likely false positives from decoded bytes);
2. if the IP count exceeds `IOC_FP_IP_THRESHOLD` (5) → same collapse;
3. otherwise show everything, untouched.

Debug sections and string tables of large binaries leak sockaddr-shape bytes
(`02 00` followed by `"errno"...` decodes to junk IPs); those are real bytes
and stay honest in the engine result, but they're noise on a screen. Why the
collapse lives in the display layer and not the extraction engine: a noise
section can also contain a genuine finding, and raw callers (tests, scripts,
AI long mode) still get the complete result.

## Small helpers

`summary_line`, `_one_line`, `_count_items`, `_ioc_values`,
`static_summary` — the format selection between stage list results and the
single-line facts the cache stores and the AI advertises.
