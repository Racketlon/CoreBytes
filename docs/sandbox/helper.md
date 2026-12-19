# The privileged helper (fixed menu, not a shell)

CoreBytes does its analysis unprivileged, but a detonation sandbox needs a few
operations only root can do: create a cgroup v2 group, write its resource caps,
migrate a process into it, tear it down. The **privileged helper**
(`rust/corebytes_helper`, binary `corebytes-helper`) is the *only* component that
runs as root, and it exists to make that privilege small and auditable. It is
built to CLAUDE.md **invariant 11** — "the privileged helper is a fixed menu, not
a shell": it accepts only an explicit list of typed operations, validates every
argument, authenticates the caller by kernel-reported credentials, and never
builds a command line or a path out of caller or sample input. The GUI **never**
runs as root; it (and the daemon/CLI) reach the helper over a local socket
through the fail-closed Python client (`sandbox/helper_client.py`).

- Rust: `rust/corebytes_helper/src/` (`main.rs`, `lib.rs`, `server.rs`,
  `auth.rs`, `sandbox.rs`) + the shared menu `rust/corebytes_schema/src/helper.rs`.
- Python: `src/corebytes/sandbox/helper_client.py`.
- Constants: `config/constants.py` (`HELPER_SOCKET_PATH`,
  `HELPER_PROTOCOL_VERSION`); `config/configs.py` (`HELPER_TIMEOUT_SECONDS`).

> **Why a separate root process at all.** cgroup v2 blocks an unprivileged box
> owner from migrating a task into a capped cgroup across the hierarchy (it has
> no write access to the common ancestor), and the cgroup limit files must stay
> root-owned or the cap is meaningless. So *something* must hold root — the
> design makes that something as dumb and as closed as possible: a fixed menu of
> typed ops, not a general "run this as root" channel.

---

## 1. Architecture — one narrow door

```mermaid
flowchart LR
  subgraph Unpriv["unprivileged (never root)"]
    GUI["GUI / daemon / CLI"]
    PC["HelperClient<br/>(helper_client.py)"]
    GUI --> PC
  end
  subgraph Priv["privileged (runs as root)"]
    SV["corebytes-helper --serve<br/>Unix socket server"]
    DP["Dispatcher"]
    SM["SandboxManager<br/>(cgroup v2)"]
    SV --> DP --> SM
  end
  PC -->|"one JSON object<br/>per connection"| SV
  SV -.->|"SO_PEERCRED uid<br/>not on the allowlist"| REJ["refused<br/>(before parsing)"]
  DP -.->|"unknown op / stray field /<br/>bad arg / bad protocol"| ERR["typed Outcome::Error<br/>(nothing runs as root)"]

  subgraph Menu["the fixed menu (corebytes_schema::helper::HelperOp)"]
    direction TB
    RO["read-only: version · ping · status"]
    RW["state-changing: start_sandbox · stop_sandbox ·<br/>set_limits · attach_process"]
  end
  DP --- Menu
```

The menu is **closed data**, not code paths discovered at runtime: `HelperOp` is
a `type`-tagged, `deny_unknown_fields` enum, so an unknown operation
tag or a stray field is a *parse error*, never something best-effort. There is no
`exec`, no path argument, no command string anywhere in the protocol — the
state-changing ops carry only a validated instance id, bounded numeric limits,
and (for one op) a pid.

### Two modes, one front door

`main.rs` dispatches on the first argument:

| Mode | Invocation | Privilege | State-changing ops |
|---|---|---|---|
| one-shot | default (stdin → stdout) | unprivileged | **refused** after validation (`lib::handle`) |
| server | `--serve` (Linux) | root, via a systemd unit | **executed** after auth (`Dispatcher`) |

Both modes share the exact same parse/validate front door — `parse_and_validate`
in `lib.rs` — so the gauntlet an attacker must pass is identical whether or not
privileged execution is wired in. The one-shot binary (and the fuzzer) call the
free `handle()`, which answers the read-only ops and *refuses* every
state-changing one (`Outcome::Refused`); only the socket server builds a
`Dispatcher`, which actually carries the op out against a `SandboxManager`.

---

## 2. The fixed menu and its argument bounds

The menu and its hard bounds live in `corebytes_schema::helper` (shared with
Python as data only — the types carry no behaviour):

| Op | Kind | Arguments | Validated by (`lib.rs`) |
|---|---|---|---|
| `version` | read-only | — | — |
| `ping` | read-only | — | — |
| `status` | read-only | — | — |
| `start_sandbox` | state-changing | `instance`, `limits` | `validate_instance` + `validate_limits` |
| `stop_sandbox` | state-changing | `instance` | `validate_instance` |
| `set_limits` | state-changing | `instance`, `limits` | `validate_instance` + `validate_limits` |
| `attach_process` | state-changing | `instance`, `pid` | `validate_instance` + `validate_pid` |

Every argument is checked against fixed bounds **before** any privileged path:

- **`instance`** — a strict *allowlist*: 1..=`INSTANCE_ID_MAX_LEN` (64) bytes of
  lowercase ASCII alphanumerics and `-`, never leading `-`. By construction the
  id can hold no path separator, whitespace, NUL, `..` boundary or shell
  metacharacter, so even once it is joined onto the cgroup root it cannot
  traverse out of the helper's own tree. `SandboxManager::instance_dir` re-checks
  that `<root>/<instance>`'s parent *is* the root as defense in depth.
- **`limits`** — bounded scalars only (`ResourceLimits`): `memory_bytes`
  1 MiB..=64 GiB, `pids` 1..=4096, `cpu_percent` 1..=100. A zero or overflowing
  value is out of range by construction, so a crafted request cannot ask for an
  unbounded sandbox. These are a security *floor* the helper applies to its own
  input regardless of any softer Python-side limit (defense in depth).
- **`pid`** — must be non-zero: `0` written to `cgroup.procs` means "the writing
  process", so a caller must never be able to make the helper migrate *itself*.

The request is also size-bounded to `MAX_REQUEST_BYTES` (64 KiB) *before*
`serde_json` ever walks it, so an over-long frame on a hostile socket is rejected
without unbounded work. `handle()` never panics on any input and always returns a
well-formed `HelperResponse`, mapping every rejection to a typed
`Outcome::Error` (`Malformed`, `UnsupportedProtocol`, `InvalidArgument`,
`NotFound`, `OperationFailed`) — a Rust parse failure is a fail-closed error,
never a silent success (invariants 8, 9).

---

## 3. Transport and caller authentication

The server (`server.rs`) listens on a local Unix domain socket
(`HELPER_SOCKET_PATH` = `/run/corebytes/helper.sock`), one request per
connection. The trust decision lives *here and nowhere else*.

- **Caller identity is kernel-reported, never from the message.** `auth.rs`
  reads `SO_PEERCRED` (`peer_uid`, a single bounded `getsockopt` — the crate's
  one audited `unsafe`, everything else is `deny(unsafe_code)`). A sample or a
  compromised client cannot forge a uid. The `--serve` allowlist (`--allow-uid`)
  decides which uids may issue operations; a uid not on it is refused *before the
  request is even parsed*, so an unauthorised peer reaches none of the dispatch
  logic. Starting with an empty allowlist is treated as misconfiguration and
  refused — the server never starts permitting everyone.
- **Socket permissions are belt, not the gate.** The socket is `chmod 0o660`;
  the `SO_PEERCRED` check is the real authorisation.
- **The binary itself must be trustworthy.** Before binding while holding root,
  `ensure_trusted_binary` refuses to run if the executable or its directory is
  not root-owned or is group/world-writable — otherwise a non-root user could
  swap in code that then runs as root. The check is skipped when not running as
  root (so dev builds run under a normal user).
- **Every served request is logged** to stderr (journalled by the service
  manager) with the caller uid and an input-free summary — invariant 11's "the
  privileged helper records what it was asked to do".

### The protocol, versioned

One JSON object per message, each stamped with `HELPER_PROTOCOL_VERSION` (`1`).
Both sides pin it; a mismatch is `UnsupportedProtocol`, never a best-effort
parse. `HelperRequest { protocol_version, op }` and
`HelperResponse { protocol_version, outcome }`, both `deny_unknown_fields`.
`Outcome` is a `kind`-tagged enum: `version`, `pong`, `status`, `ok`, `refused`,
`error`.

```mermaid
sequenceDiagram
  participant C as HelperClient (unpriv)
  participant S as server.rs (root)
  participant A as auth.rs
  participant D as Dispatcher
  participant M as SandboxManager (cgroup v2)

  C->>S: connect + one JSON request, then half-close
  S->>A: peer_uid(stream)  (SO_PEERCRED)
  A-->>S: kernel-reported uid (or error)
  alt uid missing or not on allowlist
    S-->>C: Outcome::Refused "caller not permitted"<br/>(request drained, never parsed)
  else uid allowed
    S->>D: handle(uid, raw)
    D->>D: size-bound · parse · deny_unknown_fields · validate args
    alt bad bytes / unknown op / bad arg / protocol mismatch
      D-->>C: Outcome::Error (typed)  — nothing runs as root
    else attach_process
      D->>A: process_owner_uid(pid) from /proc/<pid>
      A-->>D: real owner uid
      alt owner != caller uid
        D-->>C: Outcome::Refused "not owned by the caller"
      else owner == caller
        D->>M: write pid to cgroup.procs
        M-->>C: Outcome::Ok
      end
    else start/stop/set_limits
      D->>M: create/write/remove cgroup files
      M-->>C: Outcome::Ok  (or typed Error, fail closed)
    end
  end
  S->>S: log uid + outcome summary
```

### What the privileged side actually touches (`sandbox.rs`)

`SandboxManager` is the only part that acts on the OS as root, and it *decides
nothing* — it carries out an already-validated op (invariants 9, 11):

- one cgroup v2 directory per instance under a delegated base
  (`DEFAULT_CGROUP_ROOT` = `/sys/fs/cgroup/corebytes.slice`); the directories on
  disk are the source of truth, so it stays correct across a helper restart;
- `start` creates the dir, writes `memory.max` / `pids.max` / `cpu.max`, and —
  with an owner uid — *delegates* only the membership files
  (`cgroup.procs`, `cgroup.threads`, `cgroup.subtree_control`) to the box owner
  by `chown`. The **limit files are never delegated**, so a delegated owner can
  never raise its own caps (the kernel's secure cgroup v2 delegation set);
- `attach` writes the pid to `cgroup.procs` — but only after the dispatch layer
  confirmed, from `/proc/<pid>`'s owner, that the pid belongs to the *caller*, so
  a box user can never pull another user's task into its capped cgroup;
- `stop` removes the (empty) cgroup directory;
- any I/O error becomes a typed `SandboxError` → `Outcome::Error`; the system is
  left as the op found it (fail closed).

---

## 4. The Python client — fail closed on everything

`sandbox/helper_client.py` owns the Python side of the boundary. It **never
decides anything** (invariants 4, 9): it carries a typed request to the helper
and returns the helper's own outcome. One short-lived connection per call —
connect, send one request, half-close, read one bounded response, close.

Its contract is that **the only way forward is a clean success**. Every other
possibility raises, and the raise is the signal to the caller that the privileged
operation did not happen, so the sample must be treated as un-runnable — never
run unconfined as a weaker fallback (invariant 8):

```mermaid
flowchart TD
  CALL["HelperClient.start_sandbox / attach_process / ..."] --> CONN{socket reachable?}
  CONN -->|"no (refused / missing /<br/>timeout / perm denied)"| U["raise HelperUnavailable"]
  CONN -->|yes| RESP["read bounded reply<br/>(cap _MAX_RESPONSE_BYTES)"]
  RESP --> JSON{parseable JSON object?}
  JSON -->|no| E1["raise HelperError"]
  JSON -->|yes| VER{protocol_version == 1?}
  VER -->|no| E2["raise HelperError (mismatch)"]
  VER -->|yes| OUT{outcome present?}
  OUT -->|no| E3["raise HelperError"]
  OUT -->|yes| KIND{kind}
  KIND -->|error| E4["raise HelperError [code]"]
  KIND -->|refused| E5["raise HelperError (op refused)"]
  KIND -->|ok / version / status / pong| OK["return the outcome dict"]

  U --> FAILCLOSED["caller: sandbox unavailable<br/>→ refuse to run the sample"]
  E1 --> FAILCLOSED
  E2 --> FAILCLOSED
  E3 --> FAILCLOSED
  E4 --> FAILCLOSED
  E5 --> FAILCLOSED
```

`HelperUnavailable` is a subclass of `HelperError`, so a caller that only wants
"did it work" catches one type, while a caller that needs to tell "not installed
/ not running" from "refused" can catch the subclass. The client forwards
well-typed numbers and leaves *all* bounds-checking to the helper — it is a
transport, not a second policy. A protocol-version mismatch is a hard error on
both sides, never "proceed anyway".

---

## Related docs

- [`../rust/rust-engine.md`](../rust/rust-engine.md) — the Rust ↔ Python
  boundary and the facts-only contract the helper also obeys.
- [`./sandbox.md`](./sandbox.md) — the detonation stack the helper's cgroup ops
  back.
- [`../sandbox/policy.md`](../sandbox/policy.md) — the policy whose resolved
  limits become the helper's bounded `ResourceLimits`.
