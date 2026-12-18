# corebytes_helper fuzzing

Fuzzes the privileged helper's IPC front door (`corebytes_helper::handle`): the
size-bound → parse → validate → dispatch pipeline that reads untrusted bytes off
the local socket (CLAUDE.md invariant 11, §5).

```bash
cargo +nightly fuzz run request fuzz/corpus/request fuzz/seeds/request \
  -- -max_total_time=30 -timeout=10
```

A crash is a security bug: fix the parser/validator, then add the crashing input
as a synthetic seed under `seeds/request/`. Seeds are synthetic/benign JSON only
(never a real sample, §8).
