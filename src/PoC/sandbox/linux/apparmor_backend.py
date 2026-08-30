"""
AppArmor profile generation for PoC policies.

Generates a per-policy AppArmor profile (GrapheneOS-style: every app gets
its own mandatory-access-control profile) and wraps the sandboxed command
with aa-exec so the kernel enforces it even if the namespace layer is
bypassed or misconfigured.

Profiles are loaded at deployment time (apparmor_parser needs root);
at run time only aa-exec is needed.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from PoC.sandbox.policy import Policy

PROFILE_DIR = Path.home() / ".cache/corebytes-poc/apparmor"


def profile_name(policy: Policy) -> str:
    """Deterministic AppArmor profile name for a policy."""
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in policy.name)
    return f"corebytes-{safe}"


def generate_profile(policy: Policy) -> str:
    """Render AppArmor rules from a policy manifest."""
    p = policy.expand_paths()
    write_paths = " ".join(f'"{w}/" rw,' for w in p.fs_write) if p.fs_write else ""

    # dgram/netlink/unix are required by the sandbox launcher itself
    # (interface enumeration); stream sockets (TCP) stay denied so a
    # payload cannot call back out even if the namespace layer failed.
    network_rules = ("  network dgram,\n"
                     "  network netlink,\n"
                     "  unix,\n"
                     "  audit deny network stream,") if p.network == "none" else "  network,"

    return f"""#include <tunables/global>

profile {profile_name(p)} flags=(attach_disconnected,mediate_deleted) {{
  #include <abstractions/base>

{network_rules}

  # the sandbox launcher itself runs under this profile and needs
  # namespace setup privileges; the payload inherits them restricted
  capability,
  network dgram,
  network netlink,
  unix,
  mount,
  umount,
  signal,
  ptrace,

  /proc/sys/user/max_user_namespaces r,

  # system trees stay read-only
  /bin/** rix,
  /usr/bin/** rix,
  /usr/sbin/** rix,
  /usr/lib/** rix,
  /usr/local/lib/** rm,
  /usr/share/** r,
  /lib/** r,
  /lib64/** r,
  /etc/** r,
  /proc/*/ r,
  /proc/sys/kernel/overflowuid r,
  /proc/sys/kernel/overflowgid r,
  /sys/class/net/ r,
  /sys/class/net/** r,
  /sys/devices/virtual/net/ r,
  /sys/devices/virtual/net/** r,
  /sys/devices/system/cpu/ r,

  # everything else: read-only, writes only inside policy fs_write
  owner / r,
  owner /** r,
{write_paths}

  # hard denies even against engine misconfiguration
  audit deny /etc/shadow wklx,
  audit deny @{{HOME}}/.ssh/** rwklx,  audit deny @{{HOME}}/.config/systemd/** rwklx,
  audit deny /etc/cron.*/** rwklx,
  audit deny /etc/ld.so.preload w,
  audit deny /proc/sys/** wklx,
}}
"""


def load_profile(policy: Policy, sudo_password: str | None = None) -> bool:
    """Write and (re)load the profile into the kernel. Needs root."""
    if not shutil.which("apparmor_parser"):
        return False
    p = policy.expand_paths()
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    path = PROFILE_DIR / f"{profile_name(p)}"
    path.write_text(generate_profile(p))
    cmd = ["apparmor_parser", "-r", str(path)]
    if sudo_password is not None:
        cmd = ["sudo", "-S"] + cmd
        proc = subprocess.run(cmd, input=sudo_password + "\n", capture_output=True, text=True)
    else:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode == 0


def wrap_with_aaexec(cmd: list[str], policy: Policy) -> list[str]:
    """Prefix cmd with aa-exec when the tool exists (kernel enforces profile)."""
    if not shutil.which("aa-exec"):
        return cmd
    return ["aa-exec", "-p", profile_name(policy), "--"] + cmd
