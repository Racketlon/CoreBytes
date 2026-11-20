"""
Windows Sandbox Package.

The Windows counterpart of the Linux sandbox: it runs untrusted PE
binaries inside a Sandboxie box (the box itself is the virtual user and
virtual disk - every write the sample makes lands in the box copy
folder instead of the real profile) and turns the Sysmon event log
(see sandbox.windows.sysmon) into the same evidence stream Linux
derives from strace.

Layer parity with the Linux box, so the doctrine carries over 1:1:

    Layer 1  profile/decent isolation        (Sandboxie box)
    Layer 2  network/registry awareness      (Sandboxie NetworkAccess rules)
    Layer 3  kill decisions                  (Sysmon trace stream + monitor
                                              chain, same reason strings)
    Layer 4  wall-clock cap                  (policy timeout)

The sandbox never raises for a non-zero program exit; it only raises
(dataclass SandboxLaunchError) when the box itself could not start, so
a caller never mistakes "sandbox broken" for "attack caught".

The folder re-exports its modules like the Linux package does, so
callers can use ``corebytes.sandbox.windows.box`` either directly or
through the package.
"""

from corebytes.sandbox.windows import box
from corebytes.sandbox.windows import sysmon
from corebytes.sandbox.windows import policy

# sandbox last: sandbox.py imports box, sysmon and policy *through this
# package*, so those attributes must exist when it runs.
from corebytes.sandbox.windows import sandbox

__all__ = [
    "box",
    "policy",
    "sandbox",
    "sysmon",
]
