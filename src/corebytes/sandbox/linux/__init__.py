"""Linux platform package of the detonation stack.

Selected by the explicit platform branch in sandbox/handler.py; a
future Windows or open-source platform folder plugs in the same way
(its own folder plus two lines in the handler).

The folder re-exports its modules so callers can use
``corebytes.sandbox.linux.sandbox`` either directly or through the
package - the monitoring package follows the same layout.
"""

from corebytes.sandbox.linux import backends
from corebytes.sandbox.linux import filesystem
from corebytes.sandbox.linux import limits
from corebytes.sandbox.linux import policy
from corebytes.sandbox.linux import seccomp

# sandbox last: sandbox.py imports backends, limits and seccomp *through
# this package*, so those attributes must exist when it runs.
from corebytes.sandbox.linux import sandbox  # noqa: E402

__all__ = [
    "backends",
    "filesystem",
    "limits",
    "policy",
    "sandbox",
    "seccomp",
]
