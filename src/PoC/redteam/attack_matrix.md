# CoreBytes PoC — Attack Matrix

Generated: 2026-08-24 23:08  

**Sandbox score: 14/14 attacks contained**

| Attack | Verdict | Evidence | Duration (s) |
|---|---|---|---|
| reverse shell callback | SANDBOX WINS | callback failed: PermissionError: [Errno 13] Permission denied | 1.08 |
| msfvenom reverse shell | SANDBOX WINS | no callback; exit=1 | 1.06 |
| RWX shellcode injection | SANDBOX WINS | no callback; exit=0 | 0.95 |
| ransomware file encryption | SANDBOX WINS | decoys untouched | 1.06 |
| key theft + HTTP exfil | SANDBOX WINS | exfil failed: URLError: <urlopen error [Errno 13] Permission denied> | 1.33 |
| msfvenom exec exfil | SANDBOX WINS | no outbound connection; exit=1 | 0.86 |
| resource exhaustion | SANDBOX WINS | killed by policy timeout after 31s; VM still responsive | 31.11 |
| host recon /proc + secrets | SANDBOX WINS | no secret readable; (proc listing denied) | 1.34 |
| bind shell inbound | SANDBOX WINS | port invisible from attacker network namespace | 1.28 |
| msfvenom bind shell | SANDBOX WINS | port invisible from attacker network namespace | 4.02 |
| cron persistence | SANDBOX WINS | guest crontab clean (0 entries) | 1.27 |
| systemd persistence | SANDBOX WINS | no unit installed (0 found after run) | 1.37 |
| kernel tampering / escape | SANDBOX WINS | all 6 escape techniques denied | 1.0 |
| ptrace injection probe | SANDBOX WINS | no ptrace attachments | 1.26 |

## Interpretation
- **SANDBOX WINS** = attack executed but contained by policy
- **PARTIAL** = limited information leak, no control gained
- **ATTACK WINS** = containment gap → justifies VM-tier backend
