"""
Per-platform detector discovery for the runtime monitoring package.

The registry is the glue that lets contributors add an operating system by
creating a folder and never touching shared code:

    corebytes/monitoring/
    ├── base.py, handler.py, signals.py     shared, platform-free
    │                                       (signals.py is the generic
    │                                        table detector; tables live
    │                                        in configs per OS)
    ├── linux/      def detectors() -> list[Monitor]
    ├── windows/    def detectors() -> list[Monitor]
    └── macos/      def detectors() -> list[Monitor]   (drop-in for an
                                                        open-source
                                                        contributor)

Discovery rules:

1. every *package* directly under corebytes/monitoring/ is a platform; plain
   modules (base, signals, ...) are shared parts and never registered;
2. a platform package must expose ``detectors() -> list[Monitor]``;
3. names starting with ``_`` or ``__pycache__`` are ignored, so scratch
   folders do not break discovery;
4. an unknown platform raises KeyError with the folder name in the message,
   the same way sandbox/handler answers "unsupported OS".

Registry calls are cheap but happen per sandbox construction, so each step
(availability list, detector list) is cached: detector construction has no
state, and a platform folder only changes at install time.

Frozen installs note: a PyInstaller bundle keeps the platform packages in
the PYZ archive, where filesystem scanning finds nothing. There the
registry validates the compiled-in platform list by importing it instead -
drop-in folders remain a source-install feature.
"""

import importlib
import pkgutil
import sys
from functools import lru_cache

import corebytes.monitoring as _package
from corebytes.monitoring.base import Monitor
from corebytes.monitoring.handler import MonitorHandler

# Platform folders compiled into the product, used when filesystem
# discovery comes up empty (frozen bundle). A name stays valid only if
# the package imports and exposes detectors(); missing OS folders are
# skipped, so an OS-less build never reports a phantom platform.
_COMPILED_PLATFORMS = ("linux", "macos", "windows")


@lru_cache(maxsize=1)
def available_platforms() -> list[str]:
    """
    List every platform folder the registry can currently discover.

    Returns:
        list[str]: Lowercase platform folder names (e.g. ["linux",
            "windows"]), sorted for stable output.

    """
    names = sorted(
        module_name
        for _, module_name, is_package in pkgutil.iter_modules(_package.__path__)
        if is_package
        and not module_name.startswith("_")
        and module_name != "__pycache__"
    )
    if getattr(sys, "frozen", False):
        # Frozen bundle: platform packages live in the PYZ archive and
        # discovery may miss them (older frozen finders do not report
        # subpackages). Union in the compiled list, validating each name
        # by import so an OS folder that was never bundled is skipped.
        discovered = set(names)
        for name in _COMPILED_PLATFORMS:
            if name in discovered:
                continue
            try:
                module = importlib.import_module(f"{_package.__name__}.{name}")
            except ImportError:
                continue
            if hasattr(module, "detectors"):
                discovered.add(name)
        names = sorted(discovered)
    return names


@lru_cache(maxsize=None)
def detectors_for_platform(
    platform: str, intent: str = "detonate"
) -> tuple[Monitor, ...]:
    """
    Instantiate every detector a platform folder reports.

    The intent scopes the platform's signal rows: a policy whose intent
    answers its own questions (network access for a browser) does not
    inherit every detonate row. Detector classes are stateless, so the
    per-(platform, intent) cache keeps the cheap construction cheap.

    Args:
        platform (str): Lowercase platform name, as returned by
            available_platforms ("linux", "windows", ...).
        intent (str): The policy intent the detectors are filtered for.

    Returns:
        tuple[Monitor, ...]: Freshly built detector instances in the order
            the platform folder declared them.

    Raises:
        KeyError: If no platform folder with this name exists in
            corebytes/monitoring/.

    """
    if platform not in available_platforms():
        raise KeyError(
            f"no monitoring platform folder '{platform}' "
            f"(available: {', '.join(available_platforms())})"
        )
    module = importlib.import_module(f"{_package.__name__}.{platform}")
    detectors = list(module.detectors(intent))
    return tuple(detectors)


def handler_for_platform(platform: str, intent: str = "detonate") -> MonitorHandler:
    """
    Assemble the monitor handler a sandbox runner of this OS should carry.

    Shared detectors come first (they are the cheapest and most certain),
    followed by the platform-specific detectors in declared order. The
    handler reports the first finding, so order is priority.

    Args:
        platform (str): Lowercase platform name ("linux", "windows", ...).
        intent (str): The policy intent the signal rows are scoped for.

    Returns:
        MonitorHandler: Aggregated handler for the platform.

    Raises:
        KeyError: If the platform folder does not exist.

    """
    return MonitorHandler(list(detectors_for_platform(platform, intent)))
