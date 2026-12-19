# gui: the PySide6 desktop shell

The GUI is a **view** over the services the CLI uses. It never wraps, replaces
or reimplements the sandbox, the monitor chain or the verdict rules. All
security decisions stay in `core/` and `sandbox/`. The one interaction the GUI
adds is an interactive confirmation before a detonation: the resolved policy
is shown in a dialog and the user must approve it.

Entry point: `corebytes-gui` (script from `pyproject.toml`, bundled as
`corebytes-gui.exe` / `corebytes-gui` in the dev archives and as `main.exe`
in the Windows MSI, where a `corebytes` shim also launches the terminal CLI).

```mermaid
flowchart TD
  subgraph shell["gui/main.py — window + tray + worker wiring"]
    direction LR
    HO["Home"]
    AN["Analysis"]
    RE["Report"]
    CA["Cache"]
    PO["Policies"]
    PR["Profiles"]
    PC["Processes"]
    IN["AI Investigation"]
    SE["Settings"]
    HE["Help"]
  end
  shell --> SVC["gui/service.py (no Qt)"]
  IN --> INV["ai/investigation.py"]
  SVC --> PROF["sandbox/profiles.py<br/>(shared with the CLI)"]
  SVC --> CORE["core/engine.py · sandbox/handler.py<br/>cli/verdict.py · core/analysis_cache.py"]
  PROF --> CORE
  INV --> CORE
  CORE --> DEC["the SAME confinement + verdict decisions as the CLI"]

  classDef svc fill:#eef;
  class SVC,PROF,CORE,INV svc;
```

The GUI is a **view**: every tab routes through `gui/service.py` (Qt-free,
testable) into the exact services the CLI calls — the sandbox, the monitor
chain, the verdict rules and the shared cache. It adds presentation (reports,
themes, an action log) and one interaction — the policy-confirmation dialog
before a detonation — but it never reimplements a security decision. That is
**invariant 6 (CLI is the source of truth; GUI is a view)**: a `blocked`
cache entry refuses to detonate in the GUI exactly as in the CLI, and the
`.trusted` marker, profiles and policies are the one shared set
(`sandbox/profiles.py`) behind both interfaces.

## Tabs

- **Home** — the command centre: drop a file anywhere in the window, pick a
  file or command, choose the **profile** for this run, run analysis, start a
  confirmed sandbox run, save a companion policy, configure a policy for the
  entered file, and see the last result. A sandbox-only run never triggers a
  scanner analysis or an external upload.
- **Analysis** — stage options (VirusTotal, Hybrid Analysis), live output and
  the structured result with the verdict. The policy profile is chosen on
  Home; the analysis cache is always on and has no switch.
- **Policies** — per-app companion policies (TOML + `.trusted` marker), listed
  with the friendly name and the app key, e.g. `Firefox (firefox-esr)`.
  Add, edit and delete them inline; the app key (file stem) is preserved so
  the policy keeps applying to that app. Editing a policy from Home targets
  the entered file's key.
- **Profiles** — built-in profiles (`detonate`, `app`, `browser`) are read-only;
  custom profiles can be created, edited and deleted with the same list/form
  layout as Policies. Reserved names cannot be overwritten.
- **Processes** — the background instance registry behind `corebytes ps`,
  `corebytes --check` and `corebytes --kill`; refresh, inspect and stop.
  The filter box searches app, status, PID, reason and file without removing
  rows; the table itself is read-only. Clicking a row shows the full detail
  record (status, file, backend, exit code, reason and trace tail) below the
  table; a check never overwrites that report. Foreground GUI runs are
  registered in the shared instance folder, so `ps`, `--check` and `--cleanup`
  see them too.
- **Report** — the full result of the last analysis or sandbox run as a
  styled HTML report with a green/red verdict banner, sections for static
  findings, reputation, cloud sandbox, sandbox facts and the trace tail.
  Static findings are summarised into readable cards (YARA level, rules,
  decoders, grouped IoCs with counts) instead of raw Python repr strings.
  Noisy indicator blocks are suppressed with a visible count; **Show false
  positives** reveals them. Section names (`.plt`, `.text`, `symtab`, …) are
  highlighted in the accent colour. Bold labels follow the active palette,
  so they stay readable in light and dark themes. The Cloud Sandbox result
  is rendered as a structured table with one card per signature. **Copy
  report** and **Save as …** still export plain text.
- **Cache** — lists every cached verdict (file, SHA-256, size, time, stages,
  blocked flag). Entries or the whole cache can be deleted; the cache itself
  is always enabled because its stored verdicts are a safety record. A cached
  **blocked** verdict is served on every later run and the GUI refuses to
  detonate that file, exactly like the CLI. Old entries whose flagged verdict
  was stored as unblocked are repaired on startup.
- **AI Investigation** — ask follow-up questions about the last analysis.
  The answer is rendered once complete, as markdown (bold, bullet lists and
  headings). The context is a **compact evidence digest** grouped by source
  (reputation, cloud sandbox, static YARA/decoders, behaviour, network)
  instead of the raw report: small local models such as `gemma3:1b` have a
  4096-token window, and a raw IoC dump filled it entirely and produced
  one-word answers. The system prompt keeps the model grounded in the facts —
  it must not infer behaviour from the file name or invent scores/targets.
  The model explains the evidence but never changes the verdict. A new
  analysis or detonation clears the old chat and retargets the context.
- **Settings** — stage defaults (VT and HA are on by default), desktop
  notifications, AI model, light/dark/system theme and API keys. Keys are
  written to the same user `.env` the CLI reads. The analysis cache cannot be
  turned off here; manage stored results in the Cache tab.
- **Help** — short usage guide plus where to obtain the VirusTotal and Hybrid
  Analysis API keys (the same instructions as `corebytes --setup`) and the
  optional Ollama model. Links open in the system browser.

The system tray keeps the app alive when the window is closed. Use the tray
menu to show the window or quit. A second launch while CoreBytes is running
does **not** start another instance: it asks the running one to raise its
window and exits immediately (a local socket plus a non-blocking lock, so no
launch is parked waiting for the tray quit). Home also shows the **sandbox
stop reason** prominently after a blocked run, so a policy stop is never
hidden.

Results are delivered by keeping each background worker alive until its
signal reaches the UI; otherwise a fast finish could be garbage-collected
before the window updated.

## Notifications

When an analysis or a sandbox run finishes, the app shows a desktop
notification with the file name and the verdict (or an error bubble when a
worker fails). The toast is attributed to **CoreBytes**, not to the executable
name, on both platforms. This makes tray-only use practical: you see the
result without opening a window. Turn it off in **Settings → Notify when
analysis or sandbox finishes**; the setting is stored with the other GUI
preferences.

## Drag and drop

Drop a PE/ELF file anywhere in the window. CoreBytes fills the Home input,
switches to Analysis and starts the analysis with the current stage options.
The action log records the dropped path and everything the app then shows.

## Themes

Settings has a **Theme** selector with `system`, `light` and `dark`. All three
share the identical Fusion style sheet, so only the colours change — the
layout is the same. `system` follows the platform palette (including OS
light/dark switching); `light` and `dark` override the palette with the
shipped colours. The choice is stored with the other GUI preferences.

## Action log

For debugging, the app writes every tab switch, click, entered target, policy
change, worker result and shown verdict to
`~/.corebytes/gui-actions.log` (JSON lines, local only, rotated at 2 MB).
No API keys are logged. For AI answers the log contains both the complete
service answer (`ai_investigate_answer`, with `answer_chars`) and the text
actually rendered (`ai_answer_shown`, with `rendered_chat`) — useful to tell
a model problem from a rendering problem. For sandbox runs,
`sandbox_verdict_source` names the verdict origin (inconclusive / kill
markers / analysis) and includes the raw kill-marker lines. Send that file
with a bug report to reconstruct the session.

## Choosing a policy for a run

The Home tab has a **Profile for this run** selector (not Analysis):

- `(auto)` uses the companion policy keyed to the app/file stem if one exists,
  otherwise the built-in default for the intent (`detonate` for files,
  `app` for commands). Launcher scripts are followed first, so `firefox`
  resolves to `firefox-esr` and finds that app's policy.
- Choosing a built-in name (`detonate`, `app`, `browser`) uses that shipped
  profile for this run only.
- Choosing a custom profile (for example `AllowNetwork`) uses its saved values
  for this run only.

To give a command its **own** permanent policy — Wireshark, Chrome,
`xournalpp`, … — enter the command on Home and press **Save app policy …**.
Pick a profile and CoreBytes writes a companion TOML named after the command
(`wireshark.toml`, `chrome.toml`, …). From then on `(auto)` finds it, and the
app always runs under that policy without selecting anything each time.

The same profiles and policies are available from the CLI:
`corebytes --profiles` / `--policies` list them, `--profile NAME` /
`--policy <file>` create or edit them, and `--delete-profile NAME` /
`--delete-policy NAME` remove them. `corebytes --cached` prints the same cache
table as the GUI.

## Code layout

- `gui/main.py` — window, tray and worker wiring only.
- `gui/tabs/` — one module per tab, re-exported by `gui/tabs/__init__.py`:
  `home.py`, `analysis.py`, `policies.py`, `policy.py`, `policy_dialog.py`,
  `processes.py`, `report.py`, `cache.py`, `investigation.py`, `settings.py`
  and `help.py`.
- `gui/service.py` — headless analysis/sandbox/registry/settings functions.
  No Qt imports, so it is testable without a display. It re-exports the
  shared helpers from `sandbox/profiles.py` and keeps the trust marker in one
  place.
- `gui/formatting.py` — report HTML (verdict, false-positive suppression,
  section badges, cloud-sandbox cards, palette-aware labels) and the AI
  answer's markdown fragment.
- `gui/theme.py` — the shared style sheet and the light/dark palettes.
- `gui/audit.py` — the local JSON-lines action log.
- `gui/workers.py` — `QRunnable` wrappers that keep slow work off the UI thread.
- `ai/investigation.py` — the grounded follow-up chat (compact evidence digest).
- `sandbox/profiles.py` — GUI-free profile/policy helpers shared with the CLI.
- `config/configs.py` — GUI window size, tab names, settings defaults,
  profile suggestions and the investigation prompt.
- `config/constants.py` — fixed logo candidates and the profile name pattern.

## Building for testing

The public installer archives stay CLI-only. Separate dev archives are built
on demand:

```bash
# Linux: builds the CLI archive, the GUI archive and the combined archive
bash installers/build_corebytes.sh --gui
```

```powershell
# Windows: builds the CLI installer zip and corebytes-gui.zip
powershell -NoProfile -ExecutionPolicy Bypass -File .\installers\build_corebytes_windows.ps1 -WithGui
```

The Windows MSI is built from `WiX/Packages/Package.wxs` by
`scripts/create_msi_installer.py`; it packages the GUI, the console CLI and
the dependency bootstrap. Both builds require the PySide6 wheel set in
`installers/assets/build-wheels` for the offline Windows build. The GUI reads its icon from `Logo/Logo.png`,
`Logo/Logo.ico` or `Logo/CoreBytes.png` (first one found) and starts even if
none of them is present.

## Tests

```
QT_QPA_PLATFORM=offscreen uv run pytest tests/gui -q
```
