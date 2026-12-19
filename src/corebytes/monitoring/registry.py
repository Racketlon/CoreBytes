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
from corebytes.config import settings
from corebytes.monitoring.base import Monitor, MonitorFinding
from corebytes.monitoring.handler import MonitorHandler
from corebytes.monitoring.plugins import LoadedMonitor, load_plugins


class _SafeMonitor(Monitor):
    """
    Wraps a user plugin monitor so a bug in it cannot crash the detonation.

    A built-in monitor is our own trusted code and runs unwrapped (a bug in it
    should surface in tests, not be swallowed). A user plugin is the user's own
    code but still arbitrary: if its ``scan`` raises, that exception must not take
    down the analysis the monitor is meant to observe, so it is caught and read as
    "no finding" (fail closed, invariant 8). The plugin stays in whichever group
    (stopping or annotating) its declared authority placed it.

    """

    def __init__(self, inner: Monitor) -> None:
        """
        Wrap one plugin monitor instance.

        Args:
            inner (Monitor): The loaded plugin monitor to guard.

        """
        self._inner = inner

    def scan(self, tail: str) -> MonitorFinding | None:
        """
        Delegate to the plugin's scan, turning any error into no finding.

        Args:
            tail (str): The trace tail to scan.

        Returns:
            MonitorFinding | None: The plugin's finding, or None when it found
                nothing or raised.

        """
        try:
            return self._inner.scan(tail)
        except Exception:
            # A plugin that throws is treated as finding nothing this scan: the
            # built-ins and every other monitor keep working (fail closed).
            return None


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


def _plugin_applies(loaded: LoadedMonitor, platform: str) -> bool:
    """Whether a user plugin monitor should run on this platform.

    A plugin may optionally declare the platforms it targets with a
    ``platforms`` attribute (any iterable of lowercase names). Absent, it runs
    on every platform - most observers (traffic, process) are cross-platform.

    Args:
        loaded (LoadedMonitor): The loaded plugin monitor.
        platform (str): The platform being analysed.

    Returns:
        bool: True if the plugin has no platform restriction, or lists this one.
    """
    declared = getattr(loaded.monitor, "platforms", None)
    if declared is None:
        return True
    try:
        return platform in {str(p).lower() for p in declared}
    except TypeError:
        # A malformed 'platforms' attribute fails open to all-platforms: a
        # plugin's own bug must not silently disable the user's observer.
        return True


def handler_for_platform(
    platform: str, intent: str = "detonate", instance: str | None = None
) -> MonitorHandler:
    """
    Assemble the monitor handler a sandbox runner of this OS should carry.

    The built-in detectors come first (cheapest and most certain) in the
    stopping group, in declared order; the handler reports the first finding, so
    order is priority. Then the user's own monitor plugins
    (``~/.corebytes/monitors/<Name>/``) are loaded and, for each one the settings
    leave enabled for this platform (and instance), added either to the stopping
    group (it declared ``stop()``) or the annotating group (observe-only).

    Settings resolution is per call, never cached: a user who edits settings or
    drops in a new plugin between runs sees the change on the next detonation.
    Any monitor the user disabled is simply left out (and reported as disabled by
    the CLI/GUI, never silently). A plugin that fails to load is skipped
    (fail closed); the built-ins always run.

    Args:
        platform (str): Lowercase platform name ("linux", "windows", ...).
        intent (str): The policy intent the signal rows are scoped for.
        instance (str | None): The instance id of this run for per-instance
            monitor selection, or None for a plain one-shot detonation (global
            selection only).

    Returns:
        MonitorHandler: Aggregated handler for the platform.

    Raises:
        KeyError: If the platform folder does not exist.

    """
    # Built-in detectors are stopping monitors; they are user-toggleable by their
    # class name so the user keeps full control of their instance, but default to
    # enabled so a missing/empty settings file never weakens detection.
    stopping: list[Monitor] = [
        detector
        for detector in detectors_for_platform(platform, intent)
        if settings.monitor_enabled(type(detector).__name__, instance)
    ]
    annotating: list[Monitor] = []
    for loaded in load_plugins():
        if not _plugin_applies(loaded, platform):
            continue
        if not settings.monitor_enabled(loaded.name, instance):
            continue
        # Guard the plugin so its own bug cannot crash the detonation (the
        # built-ins above run unwrapped - they are our trusted code).
        guarded = _SafeMonitor(loaded.monitor)
        if loaded.stops:
            stopping.append(guarded)
        else:
            annotating.append(guarded)
    return MonitorHandler(stopping, annotating)
