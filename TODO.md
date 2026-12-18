# CoreBytes TODO — the 2.0 refactor

This file is the public plan for CoreBytes 2.0: what is being built, in which
order, and what is still open. It is written for contributors and for coding
agents (Claude Code, OpenCode). **Read [`CLAUDE.md`](CLAUDE.md) first** — its
invariants (§2) apply to every task below, in every language.

- **Branch:** `refactor/corebytes-2.0`. `master` stays the maintained release
  branch until the merge gate below is met.
- **Status markers:** `[ ]` open · `[~]` in progress (put your name or PR) ·
  `[x]` done. *needs go-ahead* = ask the maintainer before starting.
- **Want to help?** Open an issue saying which task you take, then a PR against
  `refactor/corebytes-2.0`. Small PRs (one analyser, one profile) are best.

---

## The goal in one paragraph

Keep Python as the application (GUI, CLI, pipeline, verdict rules, AI, OSINT)
and move the code that reads hostile bytes or touches the OS boundary into
Rust, compiled into the same executable through PyO3. Then add app boxes
(persistent sandboxes for everyday apps), sandboxed background jobs, real
kernel-level tracers, and finally an opt-in, end-to-end-encrypted sync service.
CoreBytes stays local-first, telemetry-free and GPLv3, and still ships as one
executable per platform in the same `.tar.gz` / `.zip` / `.msi` archives.

### Language decisions

| Language | Used for | Not used for |
|---|---|---|
| Python | GUI, CLI, pipeline, verdict rules, human gate, AI, VirusTotal, Hybrid Analysis | parsing hostile bytes (after Phase 1) |
| Rust | parsers, entropy, strings/IoC, YARA-X, privileged helper, app-box manager, eBPF/ETW tracers | deciding verdicts or policies |
| Go | the future sync/license/update server (separate repo) | anything inside the desktop client |
| C++ | an optional Windows API-hook DLL, only if Rust cannot do it | a general engine |

### Decided against (and why)

- **A Go daemon inside the client.** It would split sandbox logic across a
  third language and break "CLI is the source of truth". The daemon is a mode
  of the same executable instead.
- **A rewrite from scratch.** The Python code has 540 tests and a hardened
  verdict layer. We port analyser by analyser, with parity checks.
- **A C++ engine "to use C++".** No component needs it today.
- **Microservices, Kubernetes, message brokers, a plugin framework.** No
  problem they would solve yet.
- **Any telemetry or default upload.** See CLAUDE.md invariant 10.

---

## Merge gate (refactor branch → master)

All must be true, then the maintainer signs off:

- [ ] Full Python suite (540+) and all Rust tests pass; no CLAUDE.md §2 invariant changed
- [ ] Parity corpus: identical facts and identical verdicts to `master`
- [ ] Static stage measurably faster on `benchmarks/`; nothing measured is slower
- [ ] Release scripts still produce `corebytes-installer*.tar.gz`,
      `corebytes-installer-windows.zip` and `CoreBytes.msi`; each installs and
      runs on a clean VM
- [ ] Lab hardening loop (CLAUDE.md §8) run on the new build, Linux and Windows
- [ ] README, `docs/` and `RELEASE_NOTES.md` describe the new build

The merge gate is about **Phases 0–1** (and Phase 2 if it is ready). Later
phases can land on `master` afterwards as normal feature branches.

---

## Phase 0 — Groundwork

Goal: the refactor branch builds and tests itself, with no user-visible change.

- [x] Create `refactor/corebytes-2.0` from `master`
- [x] Add GitHub Actions CI (none exists yet): Linux + Windows, `uv sync`,
      pytest core suite, `black --check`, `ruff` — `.github/workflows/ci.yml`:
      Linux runs the full gated suite (`-m "not network"`, skipping the live
      VirusTotal test) + black + ruff; Windows builds and imports the engine
      (the `.pyd` path). Full Windows test coverage is a later pass.
- [x] Add `rust/` Cargo workspace with `rust-toolchain.toml` (stable) and an
      empty `corebytes_engine` PyO3 crate that exposes `version()`
- [x] Add `corebytes_schema` crate: fact types with `schema_version`, plus the
      Python-side check that turns a version mismatch into a parse error
      (`analysis/rust_engine.py`, fails closed on mismatch)
- [x] Hook `maturin build --release` into `installers/build_corebytes.sh`,
      `installers/build_corebytes_windows.ps1` and `scripts/create_msi_installer.py`
      before the PyInstaller step; confirm the `.so`/`.pyd` lands in the bundle
      — verified on both OSes: the frozen `corebytes --engine-info` loads the
      bundled engine (Linux `.so` on the host, Windows `.pyd` built GNU/abi3 on
      FlareVM). Windows release builds need a Rust toolchain on the VM (GNU +
      mingw `dlltool`); the kit-based `build_corebytes_windows.ps1` path is
      wired but still blocked on the missing offline wheel kit
- [x] Keep PyInstaller **`--onedir`** for installed builds (no temp-folder
      extraction, which matters once a root helper exists) — the `.tar.gz`/`.zip`
      installers (CLI + GUI) stay `--onedir`; only the `.msi` wraps a `--onefile`
      exe by design. The engine wiring preserved this.
- [x] CI: add `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`
      (the `rust` job in `.github/workflows/ci.yml`)
- [x] `tests/parity/`: harness that runs a Python analyser and its Rust port on
      the same input and diffs the facts — `test_entropy_parity.py` is the first,
      skipping until `corebytes_engine.shannon_entropy` exists, then a hard gate.
      Gated in CI.
- [x] Parity corpus: synthetic and benign files only (system binaries, built
      test programs, crafted edge cases). No malware in the repo —
      `tests/parity/corpus.py`, deterministic synthetic blobs, shared with
      benchmarks.
- [x] `benchmarks/`: time each static analyser and the whole static stage on
      the corpus; store results as JSON so CI can compare branches —
      `benchmarks/bench_static.py` (entropy baseline today; each port adds a
      twin entry). Results are git-ignored.
- [x] Linux release builds on an older distribution (glibc baseline), not on
      the dev machine — `installers/build_corebytes_manylinux.sh` runs the
      normal build inside `manylinux_2_28` (an isolated copy of the committed
      tree, so the host checkout/`.venv`/`rust/target` are untouched). CLI-only,
      since PySide6 pins a newer glibc; the resulting installer needs only
      **glibc 2.28** (vs a bleeding-edge dev host) — driven by the native engine
      `.so`, everything else ≤2.25.
- [x] Fix `docs/testing.md`: it names `tests/sandbox/test_bwrap_args.py`, which
      no longer exists (the argv tests are in `tests/sandbox/linux/test_backends.py`)
- [x] Fix `pyproject.toml` URLs that point to `tree/main` / `blob/main`
      (the branch is `master`)

## Phase 1 — Rust engine (`corebytes_engine`)

Goal: the static stage runs on Rust, same facts, faster. Port **one analyser
per PR**; the Python version stays until parity passes, then it is removed in
a separate PR.

- [x] `analysis/static/entropy.py` → Rust — `corebytes_engine.shannon_entropy`
      ports the per-byte loop; `calculate_shannon_entropy` dispatches to it with
      a pure-Python fallback (kept as the parity reference). Byte-identical on
      the parity corpus, ~30–90× faster (`benchmarks/`). Section/window
      iteration stays Python until the PE/ELF parsers are ported.
- [x] `analysis/static/detect_os.py` → Rust — `corebytes_engine.detect_os_format`
      ports the magic-byte classifier; `_header_description` dispatches to it with
      a pure-Python fallback (kept as the parity reference). Same string on the
      parity corpus, ~3× faster. The keyword-to-OS map and the `.sh`/`.bash`
      filename fallback stay in Python (the engine never sees the filename).
- [x] `analysis/static/ioc_extractor.py` → Rust — `corebytes_engine.IocScanner`
      ports socket-structure scanning, the `strings` algorithm and all the regex
      filters (URLs, domains, DLLs, APIs, file paths, commands). Patterns are
      passed in from `config/configs.py` (never duplicated in Rust). `extract`
      dispatches to it with the pure-Python `_extract_python` as the parity
      reference and fallback. Identical `IOCResult` on the parity corpus in both
      `structural` modes; 5×–2000× faster (`benchmarks/`), with an empty-input
      fast path so it is never slower.
- [x] `analysis/static/elf_analyzer.py` (lief) → Rust — `corebytes_engine.parse_elf`
      (goblin) returns imports, libraries, sections and the LOAD-segment
      fallback; `parse()` dispatches to it with the LIEF `_parse_python` as the
      parity reference and fallback. Byte-identical `SectionInfo` map, imports
      and libraries on synthetic dynamic + stripped ELF fixtures
      (`tests/parity`). Entropy/`is_encoded` still derived in Python.
      (lief stays installed for the fallback until Phase 1 removes it.)
- [x] `analysis/static/pefile_analyzer.py` (pefile) → Rust — `corebytes_engine`
      `.parse_pe` (goblin) returns the section map; `parse()` dispatches to it
      with the pefile `_parse_python` as the parity reference and fallback.
      Byte-identical `SectionInfo` map on synthetic PE fixtures (empty, three
      sections, over-long final section that clamps); the port reproduces
      pefile's `FileAlignment` raw-pointer adjustment, and a parse failure is
      re-raised as `pefile.PEFormatError` so bad input is rejected the same way
      on either path (`tests/parity`). Entropy/`is_encoded` still derived in
      Python. (pefile stays installed for the fallback until Phase 1 removes it.)
- [x] PE feature-add: imphash, overlay, section entropy exposure, packer hints,
      Authenticode present/absent. imphash/overlay/Authenticode-presence are
      engine facts on `parse_pe` (goblin), each byte-identical to pefile on
      synthetic fixtures — a named+ordinal import directory (imphash, with the
      oleaut32/ws2_32/wsock32 ordinal tables vendored from pefile's ordlookup),
      an appended-overlay image, and a security-directory image. The engine
      skips Authenticode blob parsing (presence only), so a malformed signature
      never makes goblin reject a real sample. Packer hints are a Python
      heuristic over the sections (tunable names + exec-entropy in `configs.py`),
      a hint only (invariant 5). Section entropy is already per-`SectionInfo`.
- [x] `analysis/static/yara_analyzer.py` (yara-python) → YARA-X. Audit: all
      1054 rule files under `analysis/static/yara/` (+ `yara/vendor/`) compile
      under YARA-X unchanged (combined and in isolation) - no rule needed
      changes. The engine exposes `YaraScanner` (yara-x 1.25 crate), compiling
      one namespace per file with the same fail-closed-per-rule behaviour;
      `scan()` dispatches to it with the yara-python `_scan_python` as the parity
      reference and fallback. Parity: same matched rules + matched pattern ids on
      synthetic rules (string/hex/regex/nocase/`uint16`+wildcards) and on the
      real packs vs benign/synthetic files (`tests/parity`). The
      `__yara_verdict__` marker and threat level stay set by Python (invariants
      5, 9). 1.08x faster scan. (yara-python stays installed for the fallback.)
- [x] `decoders/math_decoder.py` and `decoders/format_decoder.py` → Rust.
      `corebytes_engine.math_decode(data, threshold)` brute-forces the single-byte
      XOR/ADD/SUB/ROL/ROR encoders (threshold passed from the config, not
      duplicated, §6); `format_decode(data)` detects+reverses hex/base64/UTF-16.
      Both dispatch with the pure-Python `_decode_python` as the parity reference
      and fallback; facts only, no verdict (inv. 9). Parity: identical
      `DecoderResult` on the corpus plus 600 random XOR/base64/hex stress inputs
      (the base64 engine allows non-canonical trailing bits to match Python's
      lenient `b64decode`). Math ~53× faster, format ~3.3× (direct measurement on
      representative decoder inputs; not wired into the file-corpus benchmark,
      where brute-forcing a 64 KiB blob is unrepresentative and pathological)
- [x] `decoders/unicorn_decoder.py` — investigated a Rust port, decided to stay
      in Python. Measured: both the Python `unicorn` bindings and the Rust
      `unicorn-engine` crate drive the *same* libunicorn C library, so emulation
      (~3 ms for a real XOR-loop stub) and setup (~0.2 ms) costs are in C and
      identical; the only binding-level difference, Python's per-instruction
      `hook_code` callback, is ~1 ns/instruction (~0.3 ms total) — negligible. A
      port would add a heavy C-library build to the single-executable frozen
      binary and need emulation-parity checks for zero speed gain. Keep in Python.
- [ ] Stay in Python for now: `document_analyzer.py` (oletools). Revisit later
- [x] `cargo fuzz` target for every parser; run in CI for a short time per PR.
      Targets added under `rust/corebytes_engine/fuzz/`: `elf` and `pe` (goblin
      parsers) and `decoders` (math + format), each with synthetic seeds from the
      parity corpus. Standalone package (its own `[workspace]`), so it never
      enters the main `cargo build`/`clippy`/`test`. A `fuzz` CI job installs
      nightly + cargo-fuzz and runs each target 30s from its seed corpus per
      push; a crash fails the build. A longer campaign belongs in a scheduled job.
- [ ] Remove `lief`, `pefile`, `yara-python` from the `analysis` extra once
      nothing imports them
- [ ] Update `docs/analysis/` and `docs/architecture.md`

## Phase 2 — Daemon and privileged helper

Goal: one executable, several modes; only a small Rust helper runs as root.

- [~] Modes of the same executable: `corebytes gui`, `corebytes <cli flags>`,
      `corebytes daemon`, `corebytes helper`, `corebytes run --profile <name>`.
      Skeleton landed: `cli/entry.py` is the console-script + frozen entry; it
      honours the sandbox worker re-exec first, routes the mode keywords, and
      otherwise hands over to the classic CLI (fully backward compatible). `gui`
      is wired to the real shell; `daemon`/`helper`/`run` are **fail-closed
      stubs** (refuse, exit non-zero — no privileged op yet). The helper branch
      reaches its refusal before any heavy import (invariant 11). Next: give
      each stub a real implementation (below).
- [~] `corebytes daemon` (Python): Downloads watcher, scheduled scans, app-box
      manager, later sync. Started by a systemd **user** unit / Windows login.
      Landed: `corebytes/daemon/` — a polling folder watcher (`watcher.py`),
      static-only triage reusing the shared `Engine` + `cli.verdict` rule
      (`triage.py`; no detonation, no network — invariants 2, 10), a persistent
      seen-set decoupled from the analysis cache (`seen.py`), best-effort
      desktop notification (`notify.py`) and the run loop with clean SIGTERM/
      SIGINT shutdown (`service.py`). `cli/entry.py`'s daemon stub now launches
      it. Tests in `tests/daemon/`. **Next:** richer scheduled scans, the
      systemd user unit (install step), app-box manager (Phase 3), sync (P5).
- [x] `corebytes helper` (Rust, `corebytes_helper`): fixed list of typed
      operations only (CLAUDE.md invariant 11).
      Landed: the `corebytes_helper` crate + the versioned IPC menu in
      `corebytes_schema::helper` (`version`/`ping`/`status` read-only,
      `start_sandbox`/`stop_sandbox`/`set_limits`). `handle()` is the
      unprivileged front door: size-bound → parse (`deny_unknown_fields`,
      closed tag set) → validate (instance-id allowlist, bounded cgroup limits)
      → dispatch. **Privileged dispatch** (`sandbox::SandboxManager`) applies
      cgroup v2 `memory.max`/`pids.max`/`cpu.max` per instance; a `Dispatcher`
      shares the same front door but executes instead of refusing. The default
      stdin bin still refuses everything; only the socket server executes.
- [x] Linux: local socket server (`corebytes-helper --serve`) with `SO_PEERCRED`
      caller authentication (uid allowlist), 0660 socket, idle-exit, and a line
      logged per served command. `packaging/linux/` ships the systemd unit +
      config template; `installers/install_corebytes_helper.sh` installs it
      opt-in. **polkit intentionally omitted** (static uid allowlist instead of
      an unwired policy; documented in `packaging/linux/README.md`).
      Socket-activation (`.socket` + `LISTEN_FDS`) is a possible later swap.
      *Lab-validate the unit's systemd hardening + a non-allowlisted denial.*
- [x] The helper only runs from the root-owned install folder: a start-time
      guard refuses to run as root from a non-root-owned or group/world-writable
      binary or directory (`server::ensure_trusted_binary`).
- [x] Python client (`sandbox/helper_client.py`): fail-closed `HelperClient`
      (version/ping/status/start/stop/set_limits); any transport error, version
      mismatch, refusal or error raises (invariants 8, 9). The one unsafe line
      in the root binary (SO_PEERCRED `getsockopt`, + `geteuid`) is contained in
      `corebytes_helper/src/auth.rs`; the crate is `deny(unsafe_code)`.
- [ ] **Windows: helper as a Windows service, named pipe with caller check.**
      Not started — needs FlareVM to build (cross-compile) and validate; the
      Linux dispatch/validation/logging is reusable, the transport + caller
      check (`GetNamedPipeClientProcessId`/token) and cgroup→Job-Object
      equivalent are Windows-specific.
- [x] Fuzz the helper's IPC parser — `corebytes_helper/fuzz` (`request` target
      over `handle`), synthetic JSON seeds, run in the CI fuzz job per push
- [ ] **Move `--background`, `--ps`, `--kill` to talk to the daemon**, keeping
      the same CLI flags and GUI behaviour. Deferred: this reroutes a *working*
      detached-detonation subsystem (`sandbox/background.py` forks workers
      through the human gate; `--ps`/`--kill`/GUI share a file registry) through
      the daemon, which today only does static triage. Needs a design decision
      (does the triage daemon become the background-instance owner? how is the
      human gate preserved — invariants 1, 2?) and GUI + lab validation before
      touching the detonation path. No correctness gap today (CLI and GUI
      already see the same instances via the shared registry).
- [~] Installers add the units/service *needs go-ahead*. Linux opt-in installer
      landed (`install_corebytes_helper.sh`); **not** wired into the main
      install. Windows service install pending the Windows helper.

## Phase 3 — App boxes and sandboxed jobs *needs go-ahead*

Goal: run everyday apps and background jobs in persistent, profile-defined
sandboxes. Separate from the malware analysis box: online, persistent, quiet.

- [~] Profile format (TOML) in `profiles/`: binary, read-only and read-write
      paths, network on/off/allowlist, devices (GPU, audio, input), D-Bus
      names, limits. Profiles are data: validate and resolve every path; a
      bad profile fails closed.
      Landed: `src/corebytes/appbox/profile.py` — frozen `Profile` + section
      dataclasses and a fail-closed `load_profile()` (tomllib). It rejects an
      unknown key anywhere (profiles are untrusted), a schema-version mismatch,
      an out-of-range limit, a bad name (reused as the cgroup instance id / box
      folder, so the helper's allowlist), and a relative or `..` path; `~` is
      expanded and every path resolved. `profiles/linux/{spotify,obsidian}.toml`
      ship as official examples. `constants.py`: `BOXES_DIR`,
      `PROFILE_SCHEMA_VERSION`; `configs.py`: profile limit bounds. Tests
      `tests/appbox/` (15, incl. loading the shipped profiles), in the CI gate.
      **Next:** the box registry (two status fields below) and the Linux backend.
- [~] Two separate status fields per profile: *launches* and
      *isolation tested*. The GUI shows both. Landed: `appbox/registry.py` —
      `BoxRegistry`/`BoxStatus` persist the two as **independent** fields under
      `BOXES_DIR/<name>/status.json`; a launch never flips the isolation flag,
      and a corrupt file reads as unverified (§9, fail closed). Tests
      `tests/appbox/test_registry.py` (8). **Next:** surface both in the GUI/CLI.
- [ ] Signed official profiles; user profiles allowed but marked as such
- [~] Linux backend: bubblewrap + seccomp + **Landlock** + cgroups v2,
      `xdg-dbus-proxy` for D-Bus, `xdg-desktop-portal` for file pickers,
      persistent home under `~/.corebytes/boxes/<profile>/`.
      Landed: `appbox/backend_linux.py` — `build_bwrap_command(profile)` turns a
      resolved profile into a locked-down bwrap argv (unshare-all, cap-drop ALL,
      ro system view, a private `/home/<name>` over a /home tmpfs so no real home
      leaks, network only when `mode="on"`, devices/display only when declared,
      optional seccomp + dbus-proxy socket). cgroup limits go through the helper
      (`helper_limits()` → `HelperClient.start_sandbox`), never bwrap.
      **Fails closed** on `mode="allowlist"` (filtering proxy not built yet).
      Argv pinned by `tests/appbox/test_backend_linux.py` (10).
      **Cgroup placement landed:** the helper now *delegates* a new cgroup's
      membership files (`cgroup.procs`/`threads`/`subtree_control`) to the
      authenticated caller uid on `start_sandbox` while the limit files stay
      root-owned (secure delegation — the owner places tasks but cannot raise
      caps). **Launcher landed** (`appbox/launcher.py`): build argv → helper
      creates+delegates the cgroup → spawn bwrap joining the cgroup in a child
      `preexec_fn` before exec → record the launch; fail-closed on every path
      (helper down/refuses → no launch; spawn fails → cgroup torn down).
      `corebytes run --profile <name>` is wired (`cli/entry.py`). **Next:**
      Landlock layer, the net-allowlist proxy, dbus-proxy wiring, and
      lab-validating real isolation with an installed app.
- [x] Prefer Wayland; show a warning when a profile needs X11 (X11 lets apps
      read other windows and keystrokes) — `corebytes run` warns at launch when
      `display.allow_x11` is set; never blocks (some apps are X11-only)
- [ ] Apps already installed as Flatpak: read and tighten their Flatpak
      permissions instead of wrapping them again
- [~] First profiles: **Spotify**, **Obsidian** (vault folder only; community
      plugins are untrusted code) shipped; also **VLC**, **Firefox**, **Discord**,
      **GIMP**, and **Steam** (its runtime already uses bubblewrap — test nesting
      early on a VM). Still: **Epic Games** (Windows, or Heroic on Linux)
- [x] Document as unsupported: games with kernel anti-cheat (Easy Anti-Cheat,
      BattlEye, Vanguard, …), which refuse to run in sandboxes — in
      `docs/architecture.md`; CoreBytes will not weaken a box to satisfy one
- [~] Windows backend: Sandboxie-Plus boxes per profile; investigate
      AppContainer + restricted tokens + Job Objects as a native option.
      Check Sandboxie-Plus licence terms before relying on certificate-gated
      features. Document what each backend does *not* guarantee.
      Landed (code-pure, OS-independent tests): `appbox/backend_windows.py` — the
      translation layer turning a profile into a **persistent Sandboxie box**
      (no AutoDelete, `DropAdminRights`, `NetworkAccess` wall when network-off,
      `OpenFilePath`/`ReadFilePath` grants), the `Start.exe` launch command, and
      `job_object_limits()` (the twin of Linux `helper_limits`). Box names get a
      distinct `corebytesapp_` prefix (`constants.APP_BOX_PREFIX`). Fails closed
      on `allowlist`. Argv/settings pinned by `tests/appbox/test_backend_windows.py`.
      **Next (lab-bound, FlareVM):** the privileged **Windows helper service**
      (named pipe + caller-SID check; assigns the Job Object — the twin of the
      Linux `SO_PEERCRED` helper) and the launcher dispatch (`handler.py` if/elif)
      that writes the box section + starts the app; then validate real isolation.
- [ ] Sandboxed jobs: `corebytes jobs add|list|pause|remove`; on Linux, generate
      a `.service` + `.timer` pair in `~/.config/systemd/user/` whose
      `ExecStart` runs `corebytes run --profile <name> -- <cmd>`, with systemd
      hardening (`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem`, `MemoryMax` …)
- [ ] Talk to systemd over **D-Bus**, not by parsing `systemctl` output
- [ ] Windows jobs: Task Scheduler tasks launching into the app box
- [ ] Hardening audit: score existing systemd services and suggest drop-in
      overrides; applying one goes through the helper and needs confirmation
- [ ] GUI tab "App boxes & jobs" with CLI parity (CLAUDE.md invariant 6)

## Phase 4 — Settings, extensible monitors, and kernel-level tracers

### Settings & extensible monitors (cross-platform, shared Python)

Goal: let the user tune detection and choose which monitorings run, from one
`~/.corebytes` config, via CLI and GUI — without ever exposing a confinement knob.

- [x] `~/.corebytes/settings.json` override layer (`config/settings.py`): a
      curated, bounded **allowlist** over `configs.py` tunables (entropy level,
      HA timeout, perf knobs), applied at config load, fail-closed on anything
      invalid; confinement knobs (human gate, seccomp, policy) are never settable
- [x] `corebytes settings` CLI view (list/get/set/reset/reset-all/path)
- [x] `~/.corebytes/monitors/<Name>/` user **Monitor plugins**
      (`monitoring/plugins.py`): auto-load a `Monitor` subclass written by the
      user (their own local code, run in-process, fail-closed on a bad folder).
      The registry runs it alongside the built-ins; a plugin is annotate-only
      (non-evidence `[sandbox] note:` hint) unless it declares a `stop()` method,
      which opts it into the kill path + trusted evidence. Replaced the first-cut
      declarative-TOML approach (redundant with policies/profiles).
- [x] Per-instance + global monitor **selection** (`settings.monitors`): every
      monitor (built-ins by class name, plugins by name) toggled on/off, default
      enabled, resolved per-instance → global → default; `handler_for_platform`
      filters by it. CLI `settings monitors` / `monitor-enable` / `monitor-disable
      [--instance]`.
- [x] GUI Settings tab mirrors the shared settings: a bounded control per
      allowlisted tunable + a **checkable** runtime-monitor list (built-ins +
      plugins, global enable/disable), reading/writing the same
      ~/.corebytes/settings.json the CLI does (invariant 6).
- [ ] Windows app-box backend (Sandboxie-Plus box + Job Object + WFP + a SYSTEM
      named-pipe helper; investigate AppContainer + mitigation policies) *needs
      go-ahead on scope*

### Kernel-level tracers

Goal: richer, harder-to-evade evidence than strace and Sysmon.

- [ ] Linux: `corebytes_ebpf` with `aya` — exec, file open, connect, `ptrace`,
      `mprotect`/`mmap` with exec flags, for the sandboxed process tree only.
      Loaded by the helper. Plugs into `monitoring/linux/` as a detector that
      emits trusted markers
- [ ] Windows: ETW consumer with `ferrisetw` (process, file, registry,
      network), reducing the dependency on Sysmon
- [ ] Keep strace/Sysmon as fallbacks; fail closed if no tracer is available
- [ ] Lab loop on both platforms before switching the default
- [ ] Optional, later: C++ Detours hook DLL for API-level tracing inside
      Sandboxie, only if ETW is not enough *needs go-ahead*

## Phase 5 — Opt-in sync and subscriptions *needs go-ahead*

Goal: paid convenience features that need a server. Everything local stays
free and works without an account.

- [ ] Server in a **separate private repo** (`corebytes-cloud`, Go, Postgres,
      S3-compatible storage), hosted in Switzerland or the EU
- [ ] End-to-end encrypted sync of settings, policies, profiles, verdict cache,
      reports and custom YARA rules. Never sample files. Keys derived on the
      device (Argon2id); the server stores ciphertext only. Use an established
      design, not a home-made one; include a recovery key
- [ ] Signed offline license token (Ed25519), verified in Rust; grace period
      for offline use. No private keys in the client
- [ ] Payments via a merchant of record (handles VAT) or Stripe — decide
- [ ] Signed update manifests; the daemon verifies before offering an update
- [ ] Code signing for Windows builds; signed checksums for Linux archives
- [ ] Contributor License Agreement before accepting outside PRs to code that
      may be relicensed
- [ ] External security review of helper and sync before charging money
- [ ] Later: community hash reputation (hashes and verdicts only, poisoning
      protection), Team tier, Linux ARM64 builds, AppImage

## Small items that can be done any time

- [ ] Make Hybrid Analysis upload opt-in (hash lookup stays separate) *needs go-ahead*
- [ ] Sandbox run diff: before/after file-system snapshot and process tree as a
      timeline in the report
- [ ] MITRE ATT&CK technique IDs on monitor findings
- [ ] JSON / STIX 2.1 export of IoCs
- [ ] `AGENTS.md` pointing to `CLAUDE.md`, for agents that look for that name
- [ ] Threat model document in `docs/security/`: sandbox escape, malicious
      profile, parser exploit, tampered sync, tampered update, user granting
      too much
