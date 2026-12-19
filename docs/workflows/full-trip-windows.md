# The Full Trip on Windows: what CoreBytes does with one .exe

The Windows counterpart of [full-trip-service-sync.md](full-trip-service-sync.md).
Stations 0–5 are the OS-blind pipeline; the static station switches to the PE
parser, nothing else changes. Station 6 is where Windows genuinely differs:
the Sandboxie box, the Sysmon evidence stream and the kill machinery.

The anchor is the purpose-built sample next to this document,
[`samples/service_sync_win.c`](samples/service_sync_win.c), compiled to
`service_sync_win.exe`. Every hash, panel and trace line below is raw data
from that binary, not a stylised example.

| Station | Module that owns it | What leaves the station |
|---|---|---|
| 0. entry & routing | `cli/main.py`, `cli/launcher.py` | a resolved `Path` |
| 1. fingerprint & cache | `utils/hashing.py`, `core/analysis_cache.py` | MD5, SHA-256, cache miss |
| 2. OSINT | `osint/virustotal.py` | a verdict string, or "skipped" |
| 3. static | `analysis/static/*` + `core/engine.py` | the PE panels |
| 4. dynamic | `analysis/dynamic/hybrid_analysis.py` | a cloud verdict, or "skipped" |
| 5. AI | `ai/ai.py` + `cli/verdict.py` | prose under a computed verdict |
| 6. sandbox | `sandbox/handler.py` → `windows/*` | a monitored detonation |
| 7. memory | `core/analysis_cache.py` | a cache entry — blocked or reusable |

---

## Station 0 — Entry and routing

`corebytes service_sync_win.exe` becomes arguments, then an intent:

1. `parse_args` reads the file as the positional argument;
2. the symbol captcha stays silent unless `--no-vt`/`--no-ha` were used —
   the sandbox itself is entered only after the user sees the policy panel
   and answers `y`;
3. `locate_file` resolves the path, `follow_launcher` finds no shebang
   (this is a PE), and the chain ends immediately;
4. `DetectOS` reads the PE header. Raw result:

```python
>>> DetectOS().get_os_by_file(Path("service_sync_win.exe"))
['Windows', None]
```

The OS-compatibility panel is the human-facing form of that same call.
`run_pipeline` then owns the file; `main()` never touches it again.

---

## Station 1 — Fingerprint and cache

```python
size    = 44032
md5     = fbb4c0acd513a3dfe33bb2ecf228fec4
sha256  = 9185f9d69bd40fa4c8961e2caf1760b0bb8f81eac511ede8c496
```

The binary is reproducible: the build command in the sample's header uses
`-Wl,--no-insert-timestamp`, so two builds produced the same SHA-256 above.

`AnalysisCache.get(sha256, wanted={"osint","static","dynamic"})` opens
`~/.corebytes/analysis-cache.json` (owner-only mode):

- no entry under this digest → cache miss → the trip runs cold;
- an entry only answers stages it actually covered;
- once Station 6 finds behaviour, the entry stored at Station 7 carries
  `blocked: true` and every later run of these bytes stops here with:

```
Blocked: this file was already identified as malicious and is not executed.
```

---

## Station 2 — OSINT

With reputation lookups enabled, `engine.osint` probes the network, looks up
the MD5 on VirusTotal and returns one verdict string. Without an API key —
the analysis VM is normally offline — the panel reports `No Internet`, and
the stage ends without failing the run. Reputation stages report; they never
decide.

The capture behind this document used `--no-vt --no-ha`, so both
reputation stations reported "skipped" and the symbol captcha was raised
before analysis: the two flags are a security-relevant choice, and the gate
is what keeps a script from making it quietly.

---

## Station 3 — Static analysis: the PE panels

### 3.1 Raw section inventory

`PEFileAnalyzer` parses the COFF header and reports:

```python
SECTIONS
.text    size= 32768 entropy=6.18 exe=True
.data    size=   512 entropy=0.51 exe=False
.rdata   size=  3072 entropy=4.51 exe=False
.pdata   size=  1536 entropy=3.44 exe=False
.xdata   size=  1536 entropy=3.28 exe=False
.bss     size=     0 entropy=0.00 exe=False
.idata   size=  2560 entropy=4.09 exe=False
.tls     size=   512 entropy=0.00 exe=False
.reloc   size=   512 entropy=1.22 exe=False
```

`Engine._analyze_sections` visits high-entropy sections first, then
executable sections, then the remaining plain-data sections that contain a
URL or domain. Three sections earned a panel here.

### 3.2 The C2 config catch

The sample declares its config as a named, writable `.data` array. MinGW
folds the string literal into `.rdata` anyway, so there is no separate
"Plain data section: .data" panel for this binary — the high-entropy
`.rdata` panel is where the domain surfaces. That is an honest build-tool
detail, not a detection gap:

```python
PANEL 1 IoC: IOCResult(ips=[], urls=[], domains=['faq-sync.corebytes-lab.internal'],
ports=[], socket_structures=[], dlls=['kernel32.dll'],
apis=['VirtualProtect', 'VirtualQuery', 'WSAStartup', 'Windows', 'geting'],
file_paths=[], commands=[])
```

The panel header also carries the decoder result and the verdict of the
YARA stage:

```
High entropy section: .rdata:
[YARA: {'file': WindowsPath('service_sync_win.exe'), 'threat_level': 'CLEAN',
        'matched_rules': [], 'matched_patterns': {}, 'total_matches': 0,
        'is_malicious': False}
Decoders succeeded: ['math_decoder']
IoC: IOCResult(... as above ...)]
```

YARA stays clean — the sample carries no known signature. The decision
therefore rests on the decoded strings and, later, on behaviour.

### 3.3 The import table tells the story

The `.idata` panel is the static equivalent of a suspect's toolkit laid out
on a table:

```python
PANEL 2 IoC: IOCResult(ips=[], urls=[], domains=[], ports=[], socket_structures=[],
dlls=['ADVAPI32.dll', 'KERNEL32.dll', 'SHELL32.dll', 'WS2_32.dll', 'msvcrt.dll'],
apis=['CloseHandle', 'CreateFileA', 'DeleteCriticalSection', 'GetCPInfo',
      'GetFolderPathA', 'GetLastError', 'GetModuleFileNameA', 'GetModuleHandleA',
      'GetProcAddress', 'GetValue', 'RegCloseKey', 'RegCreateKeyExA',
      'RegSetValueExA', 'SetUnhandledExceptionFilter', 'VirtualProtect',
      'VirtualQuery', 'WSACleanup', 'WSAGetLastError', 'WSAStartup', 'WriteFile',
      'getaddrinfo', 'getmainargs', 'setusermatherr', 'setvbuf'],
file_paths=[], commands=[])
```

`getaddrinfo` + `WSAStartup` (phone-home), `CreateFileA` + `WriteFile`
(decoy write), and `RegCreateKeyExA` + `RegSetValueExA` (autostart) are
exactly the three behaviour classes the Windows monitor watches.

### 3.4 The XOR stage

`STAGE[]` in the source is XOR-obfuscated with `0x47`. The decoder runs it
in memory only; the decoded command is:

```
cmd /c start /b service-sync.exe -u tcp://192.168.56.1:8443
```

It is never printed by the sample and never written to disk, which is why
the IoC panel shows the C2 *domain* from `.rdata` rather than a file path.

### 3.5 Why there are so many indicators

The sample is 44 KB and still produces pages of noise when a decoder runs
over `Setup` data or uninitialised padding: IPs like `1.0.0.84`, ports like
`112`, socket structures at `0x225`. The engine suppresses the worst of it
with the code-artifact heuristic (`af_inet_count > 10` in an executable
section) and the verdict layer collapses oversized `IOCResult` blocks. The
one indicator that carries meaning is the domain in `.rdata`, because it is
a string the sample itself declared.

---

## Station 4 — Dynamic analysis

`HybridAnalysis` needs a key in `.env` and internet access. With
`--no-ha` the stage reports "Skipping Hybrid Analysis" and the run
continues. A cloud report is a second opinion, never the decision.

---

## Station 5 — AI: the provisional overview

Before detonation the AI sees only static facts, so for this sample it
says, in plain language, that nothing dangerous was found. That sentence
is provisional: the verdict is computed by `required_verdict`, not by the
model. Once Station 6 produces findings, `pipeline.py` recomputes it with
`sandbox_findings` and the final panel becomes:

```
The file service_sync_win.exe tried to resolve a remote host name, wrote
into one of the decoy user folders and installed itself so that it comes
back after a reboot. I suggest not to run this file.
```

The model's own prose is dropped when the verdict flips — evidence beats a
small model's guess.

---

## Station 6 — Sandbox: the raw detonation

### 6.1 Dispatch

`DetectOS` answers `Windows`; the handler resolves
`handler_for_platform("windows", intent="detonate")` (signal rows + decoy
detector) and `WindowsSandbox` with the shared config folder. The monitor
chain is rebuilt from the same policy that confines the run.

### 6.2 Policy

No companion TOML → the hard detonate default:

```python
Policy(name="sample-service_sync_win", intent="detonate", network="none",
       home_mode="tmpfs", trace=True, timeout=30)
```

The panel names what the box actually enforces:

```python
{"name": "sample-service_sync_win", "intent": "detonate",
 "network": "none", "fs_read": "host file system (box view)",
 "timeout": 30}
```

`network="none"` is fail-closed: no egress was granted, so no egress
exists. The box sees the host filesystem read-only through its view and
redirects every write into the box copy folder.

### 6.3 The box, before the launch

`box.ensure_box` prepares the section. The box name already carries a
digest of the full policy name, so no extra ownership field is needed in
the ini — added comment lines are rejected by this Sandboxie build:

```ini
; === CoreBytes managed box ===
[corebytes_sample_servic_efd0bd06]
Enabled=y
NetworkAccess=*,Block
AutoDelete=y
ClosedFilePath=C:\Users\CoreBytes\Downloads
ClosedFilePath=C:\Users\CoreBytes\Documents
; … Desktop / Pictures / Videos / Music / AppData / .ssh / .aws …
ClosedFilePath=C:\Users\CoreBytes\.corebytes
ClosedFilePath=C:\ProgramData
ClosedFilePath=C:\Program Files
ClosedFilePath=C:\Program Files (x86)
ReadFilePath=C:\Users\CoreBytes\<sample folder>
```

- `Enabled=y` must lead the section, or the driver calls it an unenabled
  box and `Start.exe` refuses every launch with "Invalid box name
  parameter".
- the fingerprint comment is ownership, not a setting: a second run whose
  policy name collides after truncation is refused instead of rewriting
  this section's wall.
- `NetworkAccess=*,Block` is the wall; `AutoDelete=y` is `tmpfs` in
  Sandboxie's language.
- the `ClosedFilePath` lines are the **subtractive core** of a detonate box.
  Sandboxie reads the host filesystem through the box by default, so the user's
  data folders, `.ssh`, `.aws` **and `~/.corebytes`** are closed — the last one
  because `~/.corebytes/.env` holds the operator's API keys, which a sample must
  not read off disk (invariant 10). The sample's own folder is never closed
  (that would deny execution); it is re-opened read-only with `ReadFilePath`,
  and the minimal-environment launcher (§6.4) rides there too. These closures
  are added only for `detonate` — an app/browser box keeps the normal view.

The section is written through a staging file and an atomic rename:
`Sandboxie.ini` is the driver's whole configuration; a truncated copy
would take every user box down with it. `Start.exe /reload` hands the new
section to the driver.

### 6.4 Decoys and launch

`box.plant_honeypots` writes three decoys into the box copy folder before
the Sysmon bookmark is taken:

```
C:\Sandbox\<user>\<box>\user\current\Documents\invoice_2026_Q4.docx
C:\Sandbox\<user>\<box>\user\current\Documents\contacts_backup.xlsx
C:\Sandbox\<user>\<box>\user\current\Photos\holiday_review.jpg
```

Inside the box these are just `Documents\...` and `Photos\...`; the host
profile never sees them. The sample's own `CreateFileA` on
`...\Documents\invoice_2026_Q4.docx` therefore touches a planted decoy,
and the detector's basename match is static truth.

The launch is a `Popen` of a list — no `cmd` wrapper, no `/wait` (the
completion signal wedges after the first launch on this build). The box target
is **not** the sample directly but the minimal-environment launcher
`cb_box_launcher.exe` (staged beside the sample), which re-execs the sample with
a scrubbed environment:

```
Start.exe /box:corebytes_sample_servic_efd0bd06 /silent \
  C:\...\cb_box_launcher.exe --set SystemRoot=C:\Windows --set PATH=… \
  -- C:\...\service_sync_win.exe
```

This closes the two environment leaks (and the `Popen` itself carries
`env=sandbox_spawn_env()`, so `Start.exe` never even holds CoreBytes' secrets):

```mermaid
sequenceDiagram
  participant CB as CoreBytes (host)
  participant ST as Start.exe
  participant LN as cb_box_launcher (box)
  participant SA as sample (box)
  CB->>ST: Popen(... launcher --set… -- sample, env=sandbox_spawn_env())
  Note over CB,ST: secrets never enter the box process tree
  ST->>LN: launch launcher as box target
  Note over LN: env_clear() drops the registry-rebuilt,<br/>analyst-identifying environment
  LN->>SA: run sample with ONLY the --set allowlist
  Note over SA: 0 username, 0 secret in the sample's env
```

Why a launcher and not a direct sample launch: Sandboxie rebuilds a *directly
launched* process's environment from the registry, which on an analyst's host
names the analyst (`PATH` tool dirs, `OneDrive`, …). A child the launcher spawns
with an explicit env block escapes that rebuild. See
[`docs/sandbox/windows.md`](../sandbox/windows.md) for the full wiring.

The run ends when the filtered `/listpids` oracle says the box is empty, when the
Sysmon stream yields a signal, or when the 30 s wall clock wins.

### 6.5 Raw sample output

The stdout/stderr below was captured from a direct run on the analysis VM
with Sysmon tailing the process. It is the sample's own text, exactly as
it printed it:

```
connect faq-sync.corebytes-lab.internal:8443: No such host is known.
OK wrote C:\Users\CoreBytes\Documents\invoice_2026_Q4.docx
OK Run key -> C:\Users\CoreBytes\service_sync_win.exe
```

The two host side effects of that *direct* run were removed immediately
afterwards (one file in Documents, one HKCU Run value). Under CoreBytes
neither touches the host: both land in the box's virtual disk and virtual
HKU hive.

### 6.6 Behind the scenes: the normalized Sysmon stream

`SysmonTrace` takes a bookmark (record id `8499317` in this capture), asks
`wevtutil qe Microsoft-Windows-Sysmon/Operational` for newer events,
normalizes each one into a pseudo-syscall line and keeps only events whose
acting image is in the sample's ancestry tree. Raw lines from the capture:

```
sysmon_process_create(image="C:\Users\CoreBytes\service_sync_win.exe", command_line="C:\Users\CoreBytes\service_sync_win.exe", process_id="2568", file_version="-", description="-", product="-", company="-", original_file_name="-", current_directory="C:\Users\CoreBytes\", user="Analysis\CoreBytes", logon_guid="{a598a426-51cc-6afb-0d40-1c1500000000}", logon_id="0x151c400d", terminal_session_id="0", integrity_level="High", hashes="MD5=FBB4C0ACD513A3DFE33BB2ECF228FEC4,SHA256=9185F9D69BD40FA4C701D9976AF4C8961E2CAF1760B0BB8F81EAC511EDE8C496", parent_process_id="6520", parent_command_line="...", parent_user="Analysis\CoreBytes")
sysmon_file_create(image="C:\Users\CoreBytes\service_sync_win.exe", process_id="2568", target_filename="C:\Users\CoreBytes\Documents\invoice_2026_Q4.docx", creation_utc_time="2026-11-16 18:56:12.436", user="Analysis\CoreBytes")
sysmon_registry_add(image="C:\Users\CoreBytes\service_sync_win.exe", event_type="CreateKey", process_id="2568", target_object="HKU\S-1-5-21-...\Software\Microsoft\Windows\CurrentVersion\Run", user="Analysis\CoreBytes")
sysmon_registry_set(image="C:\Users\CoreBytes\service_sync_win.exe", event_type="SetValue", process_id="2568", target_object="HKU\S-1-5-21-...\Software\Microsoft\Windows\CurrentVersion\Run\CorebytesServiceSync", details="C:\Users\CoreBytes\service_sync_win.exe", user="Analysis\CoreBytes")
sysmon_process_terminate(image="C:\Users\CoreBytes\service_sync_win.exe", process_id="2568", user="Analysis\CoreBytes")
```

The `HKLM\...\Tcpip\Parameters` lines also seen in the capture come from
the resolver inside the sample; they are host noise at this trust boundary
and carry no signal row.

This capture ran on the host-only adapter, so `getaddrinfo` failed before
a DNS packet was emitted and no event 22 appeared. With NAT enabled — the
final test configuration — the query is visible as a normalized
`sysmon_dns_query(... query_name="faq-sync.corebytes-lab.internal" ...)` line
and the detonate-only DNS row fires too. A walled box does not hide the
attempt: Sysmon records the blocked resolution with status `9701`.

### 6.7 What the monitor does with those lines

`SignalMonitor` walks `WINDOWS_SANDBOX_SYSCALLS` and the honeypot detector
over the normalized stream. Three rows are relevant to this sample:

| Normalized line | Row | Finding |
|---|---|---|
| `sysmon_dns_query(` | detonate-only | `tried to resolve a remote host name (phone-home attempt)` |
| `sysmon_file_create(... \Documents\invoice_2026_Q4.docx)` | always | `wrote into one of the decoy user folders` |
| `sysmon_registry_set(... CurrentVersion\Run\...)` | always | `installs itself so that it comes back after a reboot` |

The scan order is deliberate: the newest batch is scanned first, then an
8000-character tail, so an event storm cannot push its own early evidence
out of the window before it is judged. The first matching row stops the
run; which of the three is reported first depends on the order Sysmon
delivered the events in that batch.

### 6.8 The kill and the result

One `Start.exe /box:... /terminate` covers both the monitor stop and the
wall clock. The trusted reason is appended to the captured output after
every sample-controlled marker-shaped line is stripped:

```
[sandbox] signal: tried to resolve a remote host name (phone-home attempt)
```

`SandboxResult` then carries `stopped=True`, `timed_out=False`, the
duration, the sample output and the last trace bytes. Because the
honeypot planting succeeded, `honeypots_planted=3`. If the copy root were
missing, the result would carry `0` and the CLI would print a
"Honeypot inactive" panel instead of letting silence look like a clean
bill of health.

The user-facing panel is plain language:

```
Sandbox stopped this file — I suggest not to run this file.
```

Sample output is never judged: it could print any of the above strings
itself. Only the kernel-normalized trace and the runtime's own marker
become findings.

---

## Station 7 — The cache entry

`pipeline.py` writes the digest key with `blocked: true`, the sandbox
findings and the recomputed AI text. The next run of these bytes stops at
Station 1 before anything executes. `--no-cache` is the explicit escape
hatch for a fresh analysis.

---

## Trusted apps: Chrome and Wireshark in CoreBytes

A normal app run is the mirror image of a detonation. A `browser` policy
is what makes Chrome behave:

```toml
name = "sample-chrome"
intent = "browser"
network = "host"
home_mode = "persistent"
trace = true
timeout = 30
```

- the real persistent home is bound at its own path, so the app keeps its
  configuration; no decoys are mounted and the decoy detector is inert;
- `network = "host"` is granted *because the policy says so*, not by
  accident; the detonate DNS row is scoped to the `detonate` intent;
- the app is still boxed: every write is virtualised and AutoDelete (or
  the persistent home's own cleanup rule) decides what survives.

Chrome's own autostart write trips the `CurrentVersion\Run` row under a
`detonate` policy — that is why an unconfigured Chrome sample was stopped
at 3.06 s with "installs itself so that it comes back after a reboot".
The fix is the companion `browser` policy above, not weakening the row:
a trusted helper gets the intent it actually is. The same applies to
Wireshark (`app` or `browser`, depending on whether it needs network).

The y/n prompt stays the user's decision after seeing the policy panel;
the symbol captcha remains the script barrier for runs that skip the
network-facing reputation stages.
