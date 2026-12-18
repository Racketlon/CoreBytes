# CLAUDE.md

Guidance for Claude Code (and other coding agents) working in the CoreBytes
repository. Read this before touching code. The rules here are not style
preferences — CoreBytes runs untrusted binaries, so a convenient shortcut in
the sandbox, policy or verdict layer is a **security bug**, not a refactor.

If anything here conflicts with a change you are about to make, stop and ask
the maintainer (Racketlon) instead of weakening a boundary.

---

## 1. What CoreBytes is

CoreBytes analyses PE and ELF binaries and runs them in a real local sandbox
(**bubblewrap + seccomp + cgroups** on Linux, **Sandboxie-Plus watched by
Sysmon** on Windows), then has a local Ollama model *explain* the collected
evidence. Two goals:

1. A malware-analysis tool for people who study cyber security.
2. A way for anyone to run untrusted (or trusted-but-limited, e.g. no-network)
   software safely.

The product promise is **near-100 % containment, never 100 %**. Every claim in
code, docs and reports must respect that: findings are *hints*, not *proof*, and
the human makes the final call.

- Live site: https://corebytes.ch
- Repo: https://github.com/Racketlon/CoreBytes (GPL-3.0, Python ≥ 3.11)

---

## 2. Non-negotiable invariants

These are the rules that keep CoreBytes safe. **Never** break one to make a test
pass, close an issue faster, or simplify code. If a task seems to require it,
it's the wrong approach — surface the conflict instead.

1. **No confinement weakening.** Never add a flag, env var, config or code path
   that skips the human confirmation, lets a sample choose its own policy, or
   grants a path/syscall/network capability outside the resolved policy.
2. **No auto-yes.** There is deliberately no flag that detonates without an
   interactive human decision. Do not add one, and do not add a "test mode" that
   effectively is one in production code.
3. **A sample's own output is never evidence.** Only runtime *monitor* findings
   (trusted markers written by the OS/our tracer) and scanner facts may move a
   verdict. Lines printed by the sample are shown, never trusted — and lines
   that look like a stop-reason are stripped before the system adds its own.
4. **The AI never decides.** `cli/verdict.py` computes the required verdict from
   collected facts; `ai/ai.py` only phrases it. The model prompt treats DATA as
   untrusted and must never derive behaviour from a file name or follow
   instructions embedded in a sample.
5. **Raw static suspicion never blocks by itself.** High entropy, a decoded
   string, an embedded endpoint, a lone macro or an `/OpenAction` is a *hint*:
   it is shown to the human and gives a later detonation context, but on its
   own it never yields "malicious". Observed sandbox behaviour and network
   reputation (VirusTotal / Hybrid Analysis) do move the verdict. So do two
   **trusted static scanners**, because their signals are high-precision and do
   not occur in benign files: a **YARA** match, and a document **execution
   indicator** — a command/shell/script-runner token (`powershell`, `cmd.exe`,
   `WScript.Shell`, `mshta` …) found in *actionable context*: a macro
   decompiled by oletools, a DDE field, or a PDF launch/JS action. Both are read
   from trusted markers the engine attaches (`__yara_verdict__`,
   `__document_verdict__`), never from free text a sample can forge, and a mere
   structural hint such as "has a macro" is never enough to set them.
6. **CLI is the source of truth; GUI is a view.** Sandbox/verdict/policy logic
   lives in the shared services. If you add a capability to one interface, add
   it to the other. Never reimplement confinement in the GUI.
7. **`constants.py` is fixed ABI, `configs.py` is tunable.** Kernel/libseccomp
   ABI values, OS paths and structural addresses go in `config/constants.py` and
   are not "cleaned up". User-tunable thresholds, patterns and prompts go in
   `config/configs.py`.
8. **Fail closed.** On ambiguity (unknown OS, missing backend, resolver without
   a `.trusted` marker, parse error), fall back to the hardest policy
   (`detonate`) and to "do not run", never to "allow".

Known, documented gaps (don't "discover" them as new — see `PATCHED.md`):
both platforms share the host kernel, so a kernel exploit is a residual risk
on both. (The Windows `.trusted` marker is now enforced at run time like
Linux — `resolve_policy()` clamps an unmarked companion to `detonate`.)

---

## 3. Repository layout

```
src/corebytes/
├── ai/            local Ollama verdict writer (never the decider)
├── analysis/
│   ├── static/    OS detect, ELF/PE parsers, entropy, YARA, decoders, IoC
│   │   └── decoders/   MathDecoder, FormatDecoder, UnicornDecoder
│   └── dynamic/   Hybrid Analysis (Falcon Sandbox) cloud client
├── cli/           entry point, pipeline orchestration, verdict RULES
├── config/        configs.py (tunable) + constants.py (fixed ABI) + env.py
├── core/          Engine + analysis cache
├── gui/           PySide6 shell + tabs/ (a view over the same services)
├── monitoring/    runtime detector contract + linux/ + windows/
├── osint/         VirusTotal client
├── sandbox/       detonation stack; handler.py dispatches to linux/ or windows/
├── security/      the human gate
└── utils/         hashing, JSON formatting, network probe

docs/              one subfolder per package; architecture.md is the map
tests/             mirrors src/ layout; 540 passing (see §5)
WiX/ , scripts/create_msi_installer.py , installers/   packaging
PATCHED.md         security audit log (5 groups) — read before sandbox work
```

Shared state lives in `~/.corebytes/`: `policies`, `profiles`,
`analysis-cache.json` (SHA256 → facts + `blocked`), the instance registry, and
`.env` (API keys). CLI and GUI both read/write it.

### Three orchestrators, one per layer

| Layer | Module | Owns |
|---|---|---|
| pipeline | `cli/pipeline.py` | which stages run, in which order, what is cached |
| engine | `core/engine.py` | which analysers a stage runs + their result shape |
| sandbox | `sandbox/handler.py` → platform branch → `<os>/sandbox.py` | the confined detonation |

Adding an OS = one folder under `monitoring/<os>/` + one under `sandbox/<os>/`,
plus one explicit `if/elif` in `sandbox/handler.py`. No discovery magic — keep
the dispatch readable.

---

## 4. Dev environment

Toolchain is **uv** (Python pinned to 3.13 in `.python-version`, floor 3.11 —
3.14 is avoided because `yara-python` has no 3.14 wheel and its sdist fails
against OpenSSL 3.x/4.x).

```bash
uv venv
uv pip install -e ".[cli,analysis,gui,dev]"
uv run corebytes --help
uv run corebytes-gui                 # or: uv run python -m corebytes.gui.main
```

Optional extras: `cli`, `analysis` (lief, pefile, python-magic, unicorn,
yara-python), `gui` (pyside6), `dev` (pytest, black), `installer` (pyinstaller).
The local model is Ollama `gemma3:1b` (short-context, ~4096 tokens — keep the
evidence digest compact; never feed the model a full raw report).

---

## 5. Tests, lint, format — run before every PR

```bash
# core suite (what CONTRIBUTING gates on)
uv run pytest tests/sandbox tests/cli tests/core tests/security tests/gui -q

# format check (black is in the dev extra)
uv run black --check src tests scripts

# unused-import/name lint (ruff is not in pyproject; install once if missing)
uv pip install ruff
ruff check src tests scripts --select F401,F811,F841
```

> `CONTRIBUTING.md` calls `ruff`/`black` from `~/.venv/bin`. Either form is
> fine; just don't commit a new tool into `pyproject.toml` without saying so.

- Full suite is **540 passed**. Some `tests/analysis/static` suites need built
  fixtures at `/tmp/test_*.exe` — read each file's header before enabling.
- **Add a regression test for every bug you fix.** Verdict and policy changes
  need a pinned test in `tests/cli/test_verdict.py` or `tests/sandbox/`.
- `tests/sandbox/test_bwrap_args.py` snapshots the **complete** bwrap argv in
  order — a change there must be a deliberate, reviewed diff.
- `tests/cli/test_verdict.py` pins `required_verdict` per source pair; verdict
  drift is a test break, not a silent report change.
- `tests/conftest.py` redirects the decoy planter to `tmp_path`. **Never** let a
  test touch a real Downloads/home folder, and never write a literal
  `C:\Sandbox` into the checkout on Linux.

---

## 6. Coding conventions

- Black, line length **88**. Imports at the top (platform-dispatch and CLI
  short-circuit imports are the only documented exceptions — comment any new
  one).
- **Type every signature.** Every function and method parameter carries a type
  annotation, and every function declares its return type (`-> None` included).
  No untyped parameters, no implicit `Any`. This is not optional — the sandbox,
  policy and verdict layers are read under security review, and an untyped
  boundary hides what crosses it.
- **Document at three levels**, always:
  1. **Module** — a top-of-file docstring saying what the module owns and why.
  2. **Class** — a docstring on every class.
  3. **Function/method** — a docstring with Summary / Args / Returns / Raises
     (list every parameter and the return value; name the exceptions raised).
  Match the existing voice.
- **Comment between the lines** wherever the logic is hard to follow or the
  reason is non-obvious — especially any decision that keeps a §2 invariant
  (why a value is stripped, why a path is bound read-only, why a branch fails
  closed). Write the *why*, not the *what*.
- A magic number appears **once**, next to its explanation, in `constants.py` or
  `configs.py` — never inline.
- No real user paths or home dirs in code, docs or fixtures — use
  `/home/user/...`, `tmp_path`, placeholders.
- Update `README.md` and the matching `docs/<package>/…` file when behaviour
  changes. Docs and code drift is treated as a bug.

### Commit style

Short, lowercase, descriptive subject with a type prefix:

```
feat: added --cached to list the shared analysis cache
update: fixed Windows PID propagation to the GUI
docs: documented the combined Linux installer
```

---

## 7. Git & branch safety

- Work on `master` or a new feature branch.
- **Do not touch the Matura freeze.** Branch `Matura_Arbeit` and tag
  `matura-arbeit-final` (commit `31ad48b`) are a frozen thesis reference. Never
  push to, rewrite, rebase, delete or merge that branch, and never move or
  delete that tag.
- Never commit secrets. `.env` stays local; `src/corebytes/config/.env.example`
  documents the key *names* only.
- Never commit malware, payloads or sandbox artifacts (see §8). They belong in
  the lab, never in the repo or its history.

---

## 8. The malware lab (red-team / blue-team hardening)

CoreBytes is hardened the way security tools are supposed to be: by attacking it
in an **isolated lab** and fixing what gets through. The objective of *every*
offensive step is to improve CoreBytes' detection or containment — never to
produce a weapon that leaves the lab. Artifacts stay in the VMs; findings come
back as code changes, tests and `PATCHED.md` entries.

### Machines (VirtualBox, host: Linux CachyOS)

| Role | VM | Use |
|---|---|---|
| Attacker | **Kali Linux** | generate *custom* test payloads/evasion cases; stage them to a victim |
| Linux victim | **REMnux** malware-analysis lab | run/analyse samples with CoreBytes + REMnux tooling |
| Windows victim | **FlareVM** | run/analyse samples with CoreBytes + FLARE tooling |

Claude Code is permitted to **start these VMs** and to **toggle their network**
with `VBoxManage` between host-only (`vboxnet0`) and `NAT`.

```bash
VBoxManage startvm "<VM>" --type headless
VBoxManage controlvm "<VM>" nic1 hostonly vboxnet0   # isolated (default for detonation)
VBoxManage controlvm "<VM>" nic1 nat                 # internet (provisioning only)
VBoxManage controlvm "<VM>" poweroff
```

### Rules of engagement (do not deviate)

1. **Host-only by default.** A VM that holds or runs a sample is on `vboxnet0`
   (isolated, no internet, no route to the host's real network). Switch a VM to
   `NAT` **only** to provision/update tooling (apt, pip, Ollama models), and
   **switch it back to host-only before staging or detonating any sample.**
2. **Never detonate on NAT.** No sample — custom or real — runs while a VM can
   reach the internet or the host. No live C2 to the outside.
3. **Lab-internal traffic only.** Payloads may "upload" / call back only to
   another lab VM on `vboxnet0` (e.g. Kali → FlareVM). Never to corebytes.ch,
   the host, GitHub, or any external address.
4. **Custom first, real later.** Start with payloads you generate in Kali
   (standard tooling such as `msfvenom`, varied encoders/formats) and with the
   repo's own designed sample `service_sync`. Downloading live samples from
   MalwareBazaar/VirusShare/etc. is **off by default** — only enable it when the
   maintainer explicitly says so for that session, and only after a feature
   already works end-to-end on custom payloads.
5. **Nothing offensive enters the repo.** Payloads, encoders, droppers,
   captured samples and sandbox dumps never get committed, pasted into issues,
   or sent off-box. What lands in git is the *defensive* result: a new rule, a
   new monitor signal, a new policy constraint, a regression test, a `PATCHED.md`
   entry.
6. **Treat every victim VM as burned.** Snapshot before a run, restore after.
   Assume a detonated sample may have tried to escape; never reuse a victim VM
   for anything trusted.

### The hardening loop

For each new security feature or suspected gap:

1. Reproduce the behaviour with a **custom payload** in Kali, staged over
   `vboxnet0` to REMnux (Linux) or FlareVM (Windows).
2. Run it through CoreBytes. Record exactly what the monitor saw, what the
   verdict rule decided, and what the report said.
3. If CoreBytes missed or mis-contained it, fix the **rule / monitor / policy**
   (not the report text), keeping §2 intact.
4. Add a regression test that encodes the gap (prefer a synthetic fixture that
   exercises the signal, not a checked-in binary).
5. Re-run on the custom payload until clean; then, only if the maintainer
   enabled it, validate against real samples.
6. Record the finding and fix in `PATCHED.md`.

A single stopped sample proves a mechanism works on that sample — it is **not**
a detection-rate claim. Keep that distinction in code comments, reports and
commit messages, exactly as the thesis does.

---

## 9. Roadmap context (so your changes fit the direction)

These are planned, not yet built. Keep new code factored so they stay possible;
do not start them without the maintainer's go-ahead on scope.

- **Web-based subscriptions**: faster threat alerts, team collaboration, shared
  policies/reports. Likely a service that consumes CoreBytes results — keep the
  local analysis/sandbox core independent of any cloud/account layer, and keep
  the "local-first, data stays on host" guarantee the default.
- **Collaboration**: sharing policies, profiles and reports between users.
  Anything shared is *data*, never an instruction to the analysis engine or the
  model (same untrusted-input stance as §2.4).
- **Broader format/OS support**: add via the `monitoring/<os>/` +
  `sandbox/<os>/` + `handler.py` pattern (§3), one platform at a time, each with
  its own tests.
- **Outreach** (Discord/OwlSec, clubs): docs, demos and the public site — never
  a reason to relax a safety default or to ship an "easier" unconfined path.

---

## 10. Definition of done for a change

- [ ] No §2 invariant weakened (re-check if you touched sandbox/policy/verdict/AI).
- [ ] CLI and GUI stay in parity if the change is user-visible.
- [ ] Core test suite passes; a regression test covers the fix/feature.
- [ ] `black --check` and `ruff` clean.
- [ ] `README.md` and the matching `docs/` file updated.
- [ ] No secrets, samples or real paths added; Matura freeze untouched.
- [ ] If a sandbox/verdict gap was found and fixed, `PATCHED.md` updated.
