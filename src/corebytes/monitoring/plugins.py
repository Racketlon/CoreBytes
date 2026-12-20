"""Auto-loading of the user's own runtime Monitor plugins.

Phase 4. The runtime monitoring system is a set of :class:`~corebytes.monitoring.base.Monitor`
scanners (see ``base.py``: a monitor "takes an output tail and reports a finding
or None", and new detectors "snort output, ETW output, ..." are meant to "join
without touching the sandbox"). This module is how a user adds their own: create
a folder ``~/.corebytes/monitors/<Name>/`` with a ``main.py`` in its root that
defines a ``Monitor`` subclass (the monitor may span as many further files and
subpackages in that folder as it likes); CoreBytes imports ``main.py`` at
analysis start and runs the monitor alongside the built-in Signal and Honeypot
monitors.

Trust model (read before changing anything here):

* **The user's own local code, not a sample and not downloaded data.** A plugin
  under ``MONITORS_DIR`` is authored by the user who runs CoreBytes - the same
  trust level as a policy or profile they wrote. It is imported and executed
  **in-process**, exactly like the rest of the application. CLAUDE.md §9 forbids
  treating *shared or downloaded* data as code; a plugin is neither. It is never
  loaded from an analysed file, from a sample's bytes, or from a network source.
  Official/shared monitor packs (a future feature) will be signed before they are
  trusted this way; until then this loader only reads the local folder.
* **A plugin observes; it never weakens confinement.** A ``Monitor`` only gets a
  text *tail* through :meth:`Monitor.scan` and returns a finding. It cannot pick
  a policy, change the seccomp set, grant a path/syscall/network capability, or
  set a trusted static marker (invariants 1, 5, 9). Those are not reachable from
  the scanner contract.
* **Stop authority is opt-in and explicit.** By default a plugin's finding is
  *annotate-only*: it is shown to the analyst as a non-evidence hint and never
  stops the run or moves the verdict. A plugin that should be allowed to *stop*
  the detonation must say so clearly by defining a ``stop()`` method on its class
  (see :func:`_has_stop_authority`). Only then does a finding from it terminate
  the run and count as trusted runtime evidence, just like a built-in monitor.
* **Fail closed.** A plugin folder that cannot be imported, whose module defines
  no ``Monitor`` subclass, or whose monitor cannot be constructed, is skipped -
  analysis continues with the built-ins and every other valid plugin (invariant
  8). :func:`load_errors` reports why, for the CLI/GUI to show. A plugin is never
  allowed to crash the analysis it is meant to observe.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path

from corebytes.config.constants import MONITORS_DIR
from corebytes.monitoring.base import Monitor

# A plugin folder name must be a safe, filesystem- and settings-friendly id: it
# is also the key the user toggles the monitor by in settings.json. Bounded so a
# crafted name cannot produce an unreadable listing or an oversized settings key.
_NAME_MAX_LEN = 64
# Upper bound on how many plugin folders we even look at, so a folder stuffed
# with thousands of entries cannot stall analysis start.
_MAX_PLUGINS = 64
# The module name a plugin is imported under. Unique per plugin so two plugins
# never collide in sys.modules, and prefixed so it is obviously ours.
_MODULE_PREFIX = "corebytes_monitor_plugin_"


class MonitorPluginError(Exception):
    """A monitor plugin folder could not be loaded into a usable Monitor."""


@dataclass(frozen=True)
class LoadedMonitor:
    """One successfully loaded user monitor plugin.

    Attributes:
        name (str): The stable id the user toggles this monitor by (the plugin
            folder name, suffixed with ``:ClassName`` only when a single folder
            defines more than one monitor).
        monitor (Monitor): The constructed monitor instance; its
            :meth:`Monitor.scan` is called with the trusted trace tail.
        stops (bool): Whether this monitor may stop the run. True only when its
            class declared stop authority with a ``stop()`` method; otherwise the
            monitor is annotate-only (a non-evidence report hint).
        source (Path): The plugin folder it was loaded from (for diagnostics).
    """

    name: str
    monitor: Monitor
    stops: bool
    source: Path


def _is_safe_name(name: str) -> bool:
    """Whether a plugin folder name is a safe id.

    Args:
        name (str): The candidate folder name.

    Returns:
        bool: True if it is 1..64 lowercase/upper ascii letters, digits, ``-`` or
        ``_`` (so it is a clean settings key and report label), else False.
    """
    if not name or len(name) > _NAME_MAX_LEN:
        return False
    return all(c.isascii() and (c.isalnum() or c in "-_") for c in name)


def _has_stop_authority(obj: object) -> bool:
    """Whether a monitor class/instance has declared stop (kill) authority.

    The declaration is deliberately explicit and in the plugin author's own
    hands: a plugin that defines a callable ``stop`` on its class is saying "a
    finding from me may stop the detonation". Anything else is annotate-only.

    Args:
        obj (object): The monitor class or instance to inspect.

    Returns:
        bool: True if a callable ``stop`` attribute is present.
    """
    return callable(getattr(obj, "stop", None))


def _entry_module(folder: Path) -> Path | None:
    """Pick the Python module to import for a plugin folder.

    The entry point is ``<Name>/main.py``: a monitor can be as large as it
    likes - split across its own modules and subpackages - but ``main.py`` in
    the folder root is the one file the loader imports, and it is imported as a
    package (its folder is the package root), so ``from . import ...`` and
    ``from .sub import ...`` resolve against the plugin's own files. For
    backward compatibility an older ``__init__.py`` or ``monitor.py`` layout, or
    a folder holding a single ``.py`` file, is still accepted when there is no
    ``main.py``.

    Args:
        folder (Path): The plugin folder.

    Returns:
        Path | None: The module file to load, or None if the folder holds no
        importable Python entry point.
    """
    main = folder / "main.py"
    if main.is_file():
        return main
    init = folder / "__init__.py"
    if init.is_file():
        return init
    named = folder / "monitor.py"
    if named.is_file():
        return named
    py_files = sorted(p for p in folder.glob("*.py") if p.is_file())
    return py_files[0] if len(py_files) == 1 else None


def _import_module(name: str, entry: Path) -> object:
    """Import one plugin's entry module in isolation, failing closed.

    The module is registered in ``sys.modules`` under a unique
    ``corebytes_monitor_plugin_<name>`` id with the plugin folder as its package
    search path, so a multi-file plugin's own imports resolve. We do **not** add
    the folder to the global ``sys.path``, so a plugin cannot shadow a stdlib or
    CoreBytes module for the rest of the process.

    Args:
        name (str): The plugin folder name (used to build the module id).
        entry (Path): The module file to import.

    Returns:
        object: The imported module object.

    Raises:
        MonitorPluginError: The module could not be imported for any reason (the
            original exception is chained for the diagnostic message).
    """
    module_name = f"{_MODULE_PREFIX}{name}"
    try:
        # main.py (and a legacy __init__.py) is imported AS A PACKAGE rooted at
        # the plugin folder, so the monitor can split itself across sibling
        # modules/subpackages and reach them with relative imports
        # (``from . import ...``). A lone monitor.py / single .py is a plain
        # module. We never add the folder to global sys.path, so a plugin can
        # never shadow a stdlib or CoreBytes module for the rest of the process.
        if entry.name in ("main.py", "__init__.py"):
            spec = importlib.util.spec_from_file_location(
                module_name,
                entry,
                submodule_search_locations=[str(entry.parent)],
            )
        else:
            spec = importlib.util.spec_from_file_location(module_name, entry)
        if spec is None or spec.loader is None:
            raise MonitorPluginError(f"no import spec for {entry}")
        module = importlib.util.module_from_spec(spec)
        # Register before exec so dataclasses/typing inside the plugin resolve
        # their own module by name. Replaced wholesale on reload; never merged.
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module
    except MonitorPluginError:
        raise
    except BaseException as exc:  # noqa: BLE001 - any failure must fail closed
        # Drop a half-initialised module so a later retry starts clean.
        sys.modules.pop(module_name, None)
        raise MonitorPluginError(f"import failed: {exc}") from exc


def _monitor_classes(module: object, module_name: str) -> list[type[Monitor]]:
    """Find the Monitor subclasses a plugin module itself defines.

    Only classes *defined in the plugin module* qualify: a plugin that imports a
    built-in monitor (or the base class) for reference does not accidentally get
    it re-instantiated. The base ``Monitor`` itself is excluded.

    Args:
        module (object): The imported plugin module.
        module_name (str): Its ``__name__``, to match ``cls.__module__``.

    Returns:
        list[type[Monitor]]: The monitor classes to instantiate, in definition
        order (``vars`` preserves it on modern CPython).
    """
    classes: list[type[Monitor]] = []
    for value in vars(module).values():
        if (
            isinstance(value, type)
            and issubclass(value, Monitor)
            and value is not Monitor
            and getattr(value, "__module__", None) == module_name
        ):
            classes.append(value)
    return classes


def _load_one(folder: Path) -> list[LoadedMonitor]:
    """Load every Monitor a single plugin folder defines.

    Args:
        folder (Path): The plugin folder (``MONITORS_DIR/<Name>``).

    Returns:
        list[LoadedMonitor]: One entry per monitor class constructed from the
        folder (usually one).

    Raises:
        MonitorPluginError: The name is unsafe, no entry module exists, the module
            defines no Monitor subclass, or a monitor could not be constructed.
    """
    name = folder.name
    if not _is_safe_name(name):
        raise MonitorPluginError(
            "folder name must be 1-64 ascii letters, digits, '-' or '_'"
        )
    entry = _entry_module(folder)
    if entry is None:
        raise MonitorPluginError(
            "no Python entry module (expected main.py in the folder root, "
            "or a legacy __init__.py / monitor.py / single .py file)"
        )
    module = _import_module(name, entry)
    module_name = f"{_MODULE_PREFIX}{name}"
    classes = _monitor_classes(module, module_name)
    if not classes:
        raise MonitorPluginError("module defines no monitoring.base.Monitor subclass")
    multiple = len(classes) > 1
    loaded: list[LoadedMonitor] = []
    for cls in classes:
        try:
            # Plugins must offer a zero-argument constructor: the loader has no
            # per-plugin configuration to pass, and a failed construction is a
            # fail-closed skip rather than a crash.
            instance = cls()
        except BaseException as exc:  # noqa: BLE001 - fail closed on any error
            raise MonitorPluginError(
                f"{cls.__name__}() could not be constructed: {exc}"
            ) from exc
        label = f"{name}:{cls.__name__}" if multiple else name
        loaded.append(
            LoadedMonitor(
                name=label,
                monitor=instance,
                stops=_has_stop_authority(instance),
                source=folder,
            )
        )
    return loaded


def _plugin_folders(monitors_dir: Path) -> list[Path]:
    """List the candidate plugin folders, sorted and bounded.

    Args:
        monitors_dir (Path): The plugins root (``MONITORS_DIR``).

    Returns:
        list[Path]: Up to ``_MAX_PLUGINS`` subfolders, skipping dotfiles,
        ``_``-prefixed names and ``__pycache__``. Empty if the root is absent or
        unreadable (fail closed - no plugins, never an error).
    """
    try:
        folders = sorted(
            p
            for p in monitors_dir.iterdir()
            if p.is_dir()
            and not p.name.startswith((".", "_"))
            and p.name != "__pycache__"
        )
    except OSError:
        return []
    return folders[:_MAX_PLUGINS]


def load_plugins(monitors_dir: Path | None = None) -> list[LoadedMonitor]:
    """Load and construct every valid user monitor plugin.

    Args:
        monitors_dir (Path | None): The plugins root; defaults to the current
            ``MONITORS_DIR`` (resolved at call time so it stays test-overridable).

    Returns:
        list[LoadedMonitor]: The monitors from every folder that loaded cleanly,
        in folder-name order. An invalid folder is skipped - see
        :func:`load_errors`. A duplicate monitor name (first folder wins) is
        dropped so a settings toggle maps to exactly one monitor.
    """
    root = MONITORS_DIR if monitors_dir is None else monitors_dir
    loaded: list[LoadedMonitor] = []
    seen: set[str] = set()
    for folder in _plugin_folders(root):
        try:
            monitors = _load_one(folder)
        except MonitorPluginError:
            # Fail closed on this folder: skip it, keep the others. The reason is
            # available through load_errors for the CLI/GUI to surface.
            continue
        for mon in monitors:
            if mon.name in seen:
                continue
            seen.add(mon.name)
            loaded.append(mon)
    return loaded


def load_errors(monitors_dir: Path | None = None) -> list[tuple[str, str]]:
    """Report which plugin folders failed to load and why (for the CLI/GUI).

    Args:
        monitors_dir (Path | None): The plugins root; defaults to the current
            ``MONITORS_DIR`` (resolved at call time).

    Returns:
        list[tuple[str, str]]: ``(folder_name, message)`` for each folder that
        did not yield a usable monitor, so the user can fix their own plugin.
        Loading never fails analysis; this is purely diagnostic.
    """
    root = MONITORS_DIR if monitors_dir is None else monitors_dir
    errors: list[tuple[str, str]] = []
    for folder in _plugin_folders(root):
        try:
            _load_one(folder)
        except MonitorPluginError as exc:
            errors.append((folder.name, str(exc)))
    return errors
