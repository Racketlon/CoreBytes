"""
The sandbox backends: one folder per OS the product runs on.

Subfolders follow the registry contract the handler resolves by
platform name - ``linux`` and ``windows`` today, a new OS folder later
without a change in shared code. Shared pieces (the result types, the
handler's dispatch, the background instance plumbing) live directly in
this package.

Regular package on purpose: an implicit namespace package here breaks
submodule re-exports under PyInstaller's frozen importer
("cannot import name 'limits' from partially initialized module").

The shared pieces are re-exported like the platform packages do (the
handler last: it imports the platform packages, so those must be
importable when it runs).
"""

from corebytes.sandbox import result
from corebytes.sandbox import policy

# background and handler pull the platform packages; both are imported
# after the leaf modules so the partially-initialized-package trap the
# PyInstaller note above describes stays impossible.
from corebytes.sandbox import background
from corebytes.sandbox import handler

__all__ = [
    "background",
    "handler",
    "policy",
    "result",
]
