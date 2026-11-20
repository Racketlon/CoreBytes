## What changed

<!-- Short summary. Link the issue if there is one. -->

## Why

<!-- The problem this solves, and why the current behaviour is wrong. -->

## Safety checklist

- [ ] No confinement boundary, human confirmation or verdict rule was weakened
- [ ] CLI and GUI both updated (or the change is explicitly CLI/GUI-only)
- [ ] Regression test added for fixes and verdict/policy changes
- [ ] `uv run pytest tests/sandbox tests/cli tests/core tests/security tests/gui -q` passes
- [ ] `ruff check src tests scripts --select F401,F811,F841` and `black --check src tests scripts` pass
- [ ] Docs/README updated if behaviour changed
- [ ] No real user paths or home directories added to docs or fixtures

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the full guidelines.
