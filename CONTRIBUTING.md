# Contributing to CoreBytes

Thanks for helping improve CoreBytes. This project runs untrusted code, so
changes are reviewed with a stricter eye than usual: a convenient shortcut in
the sandbox, the policy layer or the verdict rules is a security bug, not a
refactor.

## Ground rules

- **Never weaken a confinement boundary.** No new flag that skips the human
  confirmation, no way for a sample to choose its own policy, no path outside
  the intended scope.
- **The CLI is the source of truth.** The GUI is a view over the same services.
  If you add a feature to one interface, add it to the other too.
- **Sample output is never evidence.** Only runtime monitor findings (trusted
  markers) and scanner facts may influence a verdict.
- **Add an OS, don't fork one.** Platform code belongs in `monitoring/<os>/`
  and `sandbox/<os>/`, dispatched in `sandbox/handler.py`.

## Getting set up

```bash
git clone https://github.com/Racketlon/CoreBytes.git
cd CoreBytes
uv venv
uv sync                               # CLI + GUI + analysis engine + dev tools
```

Platform prerequisites are in [docs/Prerequisites.md](docs/Prerequisites.md).
API keys are optional; the key names are documented in
`src/corebytes/config/.env.example`. Never commit a filled-in `.env`.

## Before you open a pull request

```bash
uv run pytest tests/sandbox tests/cli tests/core tests/security tests/gui -q
~/.venv/bin/ruff check src tests scripts --select F401,F811,F841
~/.venv/bin/black --check src tests scripts
```

- Add a regression test for every bug you fix. Verdict and policy changes need
  a pinned test in `tests/cli/test_verdict.py` or `tests/sandbox/`.
- Keep imports at the top of the file. Platform-dispatch and CLI short-circuit
  imports are the documented exceptions; comment them if you add another.
- Module docstring, function docstrings (Summary / Args / Returns / Raises
  where they apply) and inline comments for non-obvious decisions.
- Do not put real user paths or home directories in docs or test fixtures —
  use `/home/user/...`, `tmp_path` and placeholders.
- Update `README.md` and the matching file in `docs/` when behaviour changes.

## Commit style

Short, lowercase, descriptive subjects, e.g.:

```
update: fixed Windows PID propagation to the GUI
feat: added --cached to list the shared analysis cache
docs: documented the combined Linux installer
```

## Reporting a bug

Include the version, OS, the exact command or UI steps, and (if the GUI is
involved) the tail of `~/.corebytes/gui-actions.log`. Never attach a live
sample you do not have the rights to share. For vulnerabilities, follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.

## Code of conduct

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
