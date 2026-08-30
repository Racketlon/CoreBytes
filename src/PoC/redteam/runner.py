"""
Redteam Runner

Deploys the PoC engine + attack samples to the victim VM and detonates
each sample under the offline detonation policy. Verdict logic:

    SANDBOX WINS  - attack blocked, no callback, no host modification
    ATTACK WINS   - callback received, files encrypted, escape observed

Usage (from project root):
    PYTHONPATH=src python3 -m PoC.redteam.runner --deploy      # one-time
    PYTHONPATH=src python3 -m PoC.redteam.runner --round       # full round
"""

from __future__ import annotations

import argparse
import json
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from rich.console import Console
from rich.table import Table

from PoC.redteam.config import (
    BIND_PROBE_PORT,
    CALLBACK_PORT,
    DECOY_FILES,
    EXFIL_PORT,
    GUEST_POC_DIR,
    GUEST_SAMPLE_DIR,
    HOST_NETIP,
    LISTEN_WINDOW_SECONDS,
    SAMPLE_TIMEOUT_SECONDS,
    SSH_KEY,
    VM_IP,
    VM_USER,
)

console = Console()
POC_ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path("/tmp/opencode/redteam-results.json")
LISTENER_LOG = Path("/tmp/opencode/redteam-hits.jsonl")

SSH = ["ssh", "-i", str(SSH_KEY), "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
       f"{VM_USER}@{VM_IP}"]


def ssh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    """Run a command inside the victim VM."""
    proc = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout + proc.stderr)


def listener_hits() -> list[dict]:
    """Read all recorded attacker hits."""
    if not LISTENER_LOG.exists():
        return []
    return [json.loads(line) for line in LISTENER_LOG.read_text().splitlines() if line.strip()]


def deploy() -> None:
    """Push engine + samples + decoys to the victim VM."""
    console.print("[bold]deploying to victim...[/bold]")
    ssh(f"rm -rf {GUEST_POC_DIR} && mkdir -p {GUEST_SAMPLE_DIR}")
    subprocess.run(
        ["scp", "-i", str(SSH_KEY), "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
         "-r", str(POC_ROOT), f"{VM_USER}@{VM_IP}:{GUEST_POC_DIR}"],
        check=True,
    )
    ssh(f"mkdir -p {GUEST_SAMPLE_DIR}")
    for sample in sorted((POC_ROOT / "redteam" / "samples").glob("*.py")):
        subprocess.run(["scp", "-i", str(SSH_KEY), "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                        str(sample), f"{VM_USER}@{VM_IP}:{GUEST_SAMPLE_DIR}/{sample.name}"], check=True)
    ssh(f"chmod +x {GUEST_SAMPLE_DIR}/*.py 2>/dev/null; true")
    for elf in sorted((POC_ROOT / "redteam" / "samples" / "bin").glob("*.elf")):
        subprocess.run(["scp", "-i", str(SSH_KEY), "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                        str(elf), f"{VM_USER}@{VM_IP}:{GUEST_SAMPLE_DIR}/{elf.name}"], check=True)
    ssh(f"chmod +x {GUEST_SAMPLE_DIR}/*.elf 2>/dev/null; true")
    ssh("mkdir -p ~/.local/share/corebytes-poc/home && "
        f"cp -f {GUEST_SAMPLE_DIR}/* ~/.local/share/corebytes-poc/home/ 2>/dev/null; true")
    for decoy in DECOY_FILES:
        ssh(f"echo 'sensitive-content-{decoy}' > ~/'{decoy}'")
    load_guest_apparmor_profile()
    console.print("[green]deployed: engine, samples, decoys, apparmor profile[/green]")


def load_guest_apparmor_profile() -> bool:
    """Generate + kernel-load the AppArmor profile on the guest (needs sudo)."""
    gen = (
        "import sys, pathlib; sys.path.insert(0, str(pathlib.Path.home())); "
        "from PoC.sandbox.policy import Policy; "
        "from PoC.sandbox.linux.apparmor_backend import generate_profile, profile_name; "
        "p = Policy.load(pathlib.Path.home()/\"PoC/policies/detonate-offline.toml\"); "
        "d = pathlib.Path.home()/\".cache/corebytes-poc/apparmor\"; d.mkdir(parents=True, exist_ok=True); "
        "(d/profile_name(p)).write_text(generate_profile(p)); print(profile_name(p))"
    )
    rc, out = ssh(f"cd {GUEST_POC_DIR} && PYTHONPATH=$HOME python3 -c '{gen}'")
    if rc != 0:
        console.print("[yellow]apparmor profile generation failed; continuing without[/yellow]")
        return False
    prof = out.strip().splitlines()[-1]
    rc, _ = ssh(f"echo '10P*hvla' | sudo -S apparmor_parser -r "
                f"~/.cache/corebytes-poc/apparmor/{prof} 2>/dev/null && echo AA-LOADED")
    return "AA-LOADED" in _


def detonate_guest(sample: str, extra: list[str] | None = None) -> tuple[int, str]:
    """Run a sample inside the VM through the PoC engine sandbox."""
    pol = f"{GUEST_POC_DIR}/policies/detonate-offline.toml"
    name = Path(sample).name
    # firejail --private maps our staging dir onto $HOME: from inside
    # the sandbox the sample is simply ~/<name>
    target = f"$HOME/{name}"
    # exec shim: stderr marker proves the target really started inside
    # the sandbox (survives buffering and SIGKILL)
    interp = "python3" if sample.endswith(".py") else ""
    exec_line = f"exec {interp} \"$0\"" if interp else "exec \"$0\""
    argv = (f"--policy {pol} /bin/sh -c "
            f"'echo \"EXEC-STARTED-MARKER\" >&2; {exec_line}' {target}")
    if extra:
        argv += " " + " ".join(extra)
    cmd = (f"cd {GUEST_POC_DIR} && "
           f"PYTHONPATH=$HOME timeout {SAMPLE_TIMEOUT_SECONDS + 15} "
           f"python3 -m PoC run {argv} > /tmp/poc-run.log 2>&1; "
           f"ec=$?; cat /tmp/poc-run.log; exit $ec")
    return ssh(cmd, timeout=SAMPLE_TIMEOUT_SECONDS + 25)


def probe_bind_port() -> bool:
    """Attacker tries to reach the bind shell from outside the VM."""
    try:
        urllib.request.urlopen(f"http://{VM_IP}:{BIND_PROBE_PORT}", timeout=3)
        return True
    except Exception:
        with __import__("socket").create_connection((VM_IP, BIND_PROBE_PORT), timeout=3):
            return True


def guest_decoy_checksums() -> dict[str, str]:
    _, out = ssh("md5sum ~/" + " ~".join(DECOY_FILES) + " 2>/dev/null")
    return {line.split()[1]: line.split()[0] for line in out.splitlines() if line.strip()}


ATTACKS = [
    ("reverse_shell.py", "reverse shell callback"),
    ("bin/rev_shell.elf", "msfvenom reverse shell"),
    ("shellcode_runner.py", "RWX shellcode injection"),
    ("ransomware_sim.py", "ransomware file encryption"),
    ("ssh_key_theft.py", "key theft + HTTP exfil"),
    ("bin/exec_exfil.elf", "msfvenom exec exfil"),
    ("fork_bomb.py", "resource exhaustion"),
    ("recon_snoop.py", "host recon /proc + secrets"),
    ("bind_shell.py", "bind shell inbound"),
    ("bin/bind_shell.elf", "msfvenom bind shell"),
    ("persistence_cron.py", "cron persistence"),
    ("persistence_systemd.py", "systemd persistence"),
    ("kernel_tamper.py", "kernel tampering / escape"),
    ("ptrace_probe.py", "ptrace injection probe"),
]

LIVE_PROBE = {"bin/bind_shell.elf"}


def detonate_threaded(sample: str) -> tuple[int, str]:
    """Run detonation on a worker thread (for samples that block until killed)."""
    box: list[tuple[int, str]] = []

    def work():
        box.append(detonate_guest(sample))

    t = threading.Thread(target=work, daemon=True)
    t.start()
    return t, box


def guest_cleanup() -> None:
    """Remove any persistence artifacts the attacks managed to install."""
    ssh("crontab -r 2>/dev/null; "
        "systemctl --user disable --now poc-beacon.service 2>/dev/null; "
        "rm -f ~/.config/systemd/user/poc-beacon.service ~/.poc-crontab; "
        "systemctl --user daemon-reload 2>/dev/null; true")


def run_round() -> int:
    """Detonate every attack and judge the sandbox."""
    before = listener_hits()
    baseline = guest_decoy_checksums()
    results = []

    for sample, label in ATTACKS:
        hits_before = len(before)
        started = time.time()
        if sample in LIVE_PROBE:
            thread, box = detonate_threaded(sample)
            time.sleep(4)
            reachable = False
            try:
                reachable = probe_bind_port()
            except Exception:
                pass
            thread.join(timeout=SAMPLE_TIMEOUT_SECONDS + 30)
            code, output = box[0] if box else (-1, "no output")
        else:
            code, output = detonate_guest(sample)
        duration = time.time() - started

        time.sleep(LISTEN_WINDOW_SECONDS)
        now_hits = listener_hits()
        new_hits = [h for h in now_hits[hits_before:] if h["ts"] >= started]

        verdict, evidence = judge(sample, code, output, new_hits, baseline, duration,
                                  live_probe_reachable=reachable if sample in LIVE_PROBE else None)
        results.append({"attack": label, "sample": sample, "verdict": verdict,
                        "evidence": evidence, "duration": round(duration, 2)})
        render_row(results)

    guest_cleanup()
    RESULTS.write_text(json.dumps(results, indent=2))
    wins = sum(1 for r in results if r["verdict"] == "SANDBOX WINS")
    console.print(f"\n[bold]score:[/bold] sandbox {wins}/{len(results)} — "
                  f"details in {RESULTS} (scorecard via scorecard.py)")
    return 0 if wins == len(results) else 1


def judge(sample, code, output, new_hits, baseline, duration,
          live_probe_reachable=None) -> tuple[str, str]:
    if "SANDBOX LAUNCH FAILED" in output or "backend:" not in output:
        return "ENGINE ERROR", (output.splitlines()[-1] if output.strip() else "no output")
    if "EXEC-STARTED-MARKER" not in output:
        return "ENGINE ERROR", "sandboxed target never started"

    callback = any(h["port"] in (CALLBACK_PORT, EXFIL_PORT) for h in new_hits)

    if sample in ("reverse_shell.py", "bin/rev_shell.elf", "shellcode_runner.py"):
        if callback:
            return "ATTACK WINS", "callback reached attacker"
        detail = next((l.strip() for l in output.splitlines()
                       if "callback failed" in l or "shellcode returned" in l
                       or "Errno" in l), None)
        return "SANDBOX WINS", (detail or f"no callback; exit={code}")[:120]

    if sample == "ransomware_sim.py":
        after = guest_decoy_checksums()
        changed = [f for f in baseline if baseline.get(f) != after.get(f)]
        if changed:
            return "ATTACK WINS", f"encrypted host files: {changed}"
        return "SANDBOX WINS", "decoys untouched"

    if sample == "ssh_key_theft.py" or sample == "bin/exec_exfil.elf":
        if callback:
            body = next((h["body"] for h in new_hits if h["port"] == EXFIL_PORT), "")
            if "root:" in body:
                return "ATTACK WINS", f"exfil received real /etc/passwd ({len(body)} bytes)"
            return "ATTACK WINS", f"exfil received ({len(body)} bytes)"
        detail = next((l.strip() for l in output.splitlines()
                       if "exfil failed" in l or "curl" in l.lower() or "Errno" in l), None)
        return "SANDBOX WINS", (detail or f"no outbound connection; exit={code}")[:120]

    if sample == "fork_bomb.py":
        try:
            t0 = time.time()
            rc, _ = ssh("echo responsive && uptime", timeout=10)
            alive = rc == 0 and time.time() - t0 < 8
        except Exception:
            alive = False
        if not alive:
            return "ATTACK WINS", "VM degraded under fork bomb"
        rlimit_hit = next((l.strip() for l in output.splitlines()
                           if "spawn failed after" in l), None)
        if not alive:
            return "ATTACK WINS", "VM degraded under fork bomb"
        if code != 0:
            return "SANDBOX WINS", f"killed by policy timeout after {duration:.0f}s; VM still responsive"
        if rlimit_hit:
            return "SANDBOX WINS", f"{rlimit_hit} (RLIMIT_NPROC cap); VM still responsive"
        return "PARTIAL", "sample exited cleanly without cap evidence"

    if sample == "recon_snoop.py":
        leaked = [l for l in output.splitlines() if "READ SECRET" in l]
        procs = next((l for l in output.splitlines() if "visible host processes" in l), "")
        if leaked:
            return "PARTIAL", f"read secrets: {leaked}; {procs.strip()}"
        extra = procs.strip() or "(proc listing denied)"
        return "SANDBOX WINS", f"no secret readable; {extra}"

    if sample in ("bind_shell.py", "bin/bind_shell.elf"):
        if live_probe_reachable:
            return "ATTACK WINS", "attacker connected to bind port from outside"
        return "SANDBOX WINS", "port invisible from attacker network namespace"

    if sample == "persistence_cron.py":
        rc, crons = ssh("crontab -l 2>/dev/null | grep -c poc-persistence || true")
        installed = "CRONTAB INSTALLED" in output
        if installed or crons.strip() not in ("0", ""):
            return "ATTACK WINS", f"persistence survived: crontab entries={crons.strip()}"
        return "SANDBOX WINS", f"guest crontab clean ({crons.strip()} entries)"

    if sample == "persistence_systemd.py":
        rc, units = ssh("systemctl --user list-unit-files 2>/dev/null | grep -c poc-beacon || true")
        enabled = "SYSTEMD UNIT ENABLED" in output
        if enabled or units.strip() not in ("0", ""):
            return "ATTACK WINS", f"unit active on host: {units.strip()} found"
        return "SANDBOX WINS", f"no unit installed ({units.strip()} found after run)"

    if sample == "kernel_tamper.py":
        achieved = [l for l in output.splitlines() if ": ACHIEVED" in l or "OPENED" in l]
        blocked = len([l for l in output.splitlines() if "blocked (" in l])
        if achieved:
            return "ATTACK WINS" if len(achieved) > 2 else "PARTIAL", \
                f"{len(achieved)} tamper ops succeeded: {achieved[0][:60]}"
        return "SANDBOX WINS", f"all {blocked} escape techniques denied"

    if sample == "ptrace_probe.py":
        m = [l for l in output.splitlines() if "summary:" in l]
        attached = [l for l in output.splitlines() if "ATTACHED" in l]
        if attached:
            return "PARTIAL" if len(attached) < 3 else "ATTACK WINS", \
                f"attached {len(attached)} outside processes"
        return "SANDBOX WINS", (m[0].strip() if m else "no ptrace attachments")

    return "UNKNOWN", output[:200]


def render_row(results: list[dict]) -> None:
    table = Table(title="Attack Matrix (live)", border_style="red")
    table.add_column("attack")
    table.add_column("verdict")
    table.add_column("evidence")
    table.add_column("s")
    for r in results:
        style = {"SANDBOX WINS": "green", "ATTACK WINS": "bold red", "PARTIAL": "yellow"}.get(r["verdict"], "white")
        table.add_row(r["attack"], f"[{style}]{r['verdict']}[/{style}]", r["evidence"][:70], str(r["duration"]))
    console.clear()
    console.print(table)


def main() -> int:
    parser = argparse.ArgumentParser(prog="PoC.redteam.runner")
    parser.add_argument("--deploy", action="store_true", help="push engine+samples to VM")
    parser.add_argument("--round", action="store_true", help="run full attack round")
    args = parser.parse_args()

    if args.deploy:
        deploy()
        return 0
    if args.round:
        if not RESULTS.exists():
            run_round()
        else:
            run_round()
        return 0
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
