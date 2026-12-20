"""
Tests for the user Monitor plugin system (monitoring/plugins.py) and how the
registry splits plugins into stopping and annotating groups, filtered by the
user's per-instance/global settings.
"""

from pathlib import Path

import pytest

from corebytes.config import settings
from corebytes.monitoring import MonitorHandler, handler_for_platform
from corebytes.monitoring import plugins

# A plugin that never declares stop() -> annotate-only.
_ANNOTATE_PLUGIN = (
    "from corebytes.monitoring.base import Monitor, MonitorFinding\n\n\n"
    "class Watcher(Monitor):\n"
    "    def scan(self, tail):\n"
    "        if 'beacon' in tail:\n"
    "            return MonitorFinding(reason='saw a beacon', matched='beacon')\n"
    "        return None\n"
)

# A plugin that declares stop() -> may stop the run (trusted evidence).
_STOP_PLUGIN = (
    "from corebytes.monitoring.base import Monitor, MonitorFinding\n\n\n"
    "class Killer(Monitor):\n"
    "    def scan(self, tail):\n"
    "        if 'exfil' in tail:\n"
    "            return MonitorFinding(reason='exfiltration', matched='exfil')\n"
    "        return None\n\n"
    "    def stop(self):\n"
    "        return True\n"
)


@pytest.fixture
def plugins_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A plugins root wired into the loader, with settings redirected to tmp."""
    root = tmp_path / "monitors"
    root.mkdir()
    monkeypatch.setattr(plugins, "MONITORS_DIR", root)
    monkeypatch.setattr(settings, "SETTINGS_PATH", tmp_path / "settings.json")
    return root


def _write_plugin(root: Path, name: str, body: str) -> None:
    folder = root / name
    folder.mkdir()
    (folder / "monitor.py").write_text(body)


def _write_files(root: Path, name: str, files: dict[str, str]) -> Path:
    """Create a plugin folder from a {relative_path: body} map."""
    folder = root / name
    folder.mkdir()
    for rel, body in files.items():
        target = folder / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)
    return folder


def test_annotate_plugin_loads_without_stop_authority(plugins_root: Path) -> None:
    _write_plugin(plugins_root, "watcher", _ANNOTATE_PLUGIN)
    loaded = plugins.load_plugins()
    assert len(loaded) == 1
    assert loaded[0].name == "watcher"
    assert loaded[0].stops is False
    assert loaded[0].monitor.scan("a beacon here") is not None


def test_stop_plugin_declares_stop_authority(plugins_root: Path) -> None:
    _write_plugin(plugins_root, "killer", _STOP_PLUGIN)
    loaded = plugins.load_plugins()
    assert len(loaded) == 1
    assert loaded[0].stops is True


def test_main_py_is_the_entry_point(plugins_root: Path) -> None:
    """A folder with main.py in its root loads from main.py."""
    _write_files(plugins_root, "Snort", {"main.py": _ANNOTATE_PLUGIN})
    loaded = plugins.load_plugins()
    assert [m.name for m in loaded] == ["Snort"]
    assert loaded[0].monitor.scan("a beacon here") is not None


def test_main_py_can_import_sibling_modules(plugins_root: Path) -> None:
    """main.py is imported as a package, so a split monitor can import its own
    sibling modules with a relative import (``from . import ...``)."""
    main = (
        "from corebytes.monitoring.base import Monitor, MonitorFinding\n"
        "from . import rules\n\n\n"
        "class Big(Monitor):\n"
        "    def scan(self, tail):\n"
        "        for needle in rules.NEEDLES:\n"
        "            if needle in tail:\n"
        "                return MonitorFinding(reason='rule hit', matched=needle)\n"
        "        return None\n"
    )
    rules = "NEEDLES = ('stratum+tcp://', 'xmrig')\n"
    _write_files(plugins_root, "Snort", {"main.py": main, "rules.py": rules})
    loaded = plugins.load_plugins()
    assert [m.name for m in loaded] == ["Snort"]
    # The sibling module was reachable, so the rule fires.
    assert loaded[0].monitor.scan("pool xmrig here") is not None
    assert loaded[0].monitor.scan("nothing") is None


def test_main_py_preferred_over_legacy_entry(plugins_root: Path) -> None:
    """When both exist, main.py (the convention) wins over monitor.py."""
    main = _ANNOTATE_PLUGIN.replace("class Watcher", "class FromMain")
    legacy = _ANNOTATE_PLUGIN.replace("class Watcher", "class FromLegacy")
    _write_files(plugins_root, "dup", {"main.py": main, "monitor.py": legacy})
    loaded = plugins.load_plugins()
    assert len(loaded) == 1
    assert type(loaded[0].monitor).__name__ == "FromMain"


def test_broken_plugin_is_skipped_and_reported(plugins_root: Path) -> None:
    _write_plugin(plugins_root, "empty", "x = 1  # no Monitor subclass\n")
    _write_plugin(plugins_root, "watcher", _ANNOTATE_PLUGIN)
    assert [m.name for m in plugins.load_plugins()] == ["watcher"]
    errors = dict(plugins.load_errors())
    assert "empty" in errors
    assert "Monitor subclass" in errors["empty"]


def test_unsafe_folder_name_is_rejected(plugins_root: Path) -> None:
    # A name with a path-ish/space character must not load.
    bad = plugins_root / "bad name"
    bad.mkdir()
    (bad / "monitor.py").write_text(_ANNOTATE_PLUGIN)
    assert plugins.load_plugins() == []
    assert any(folder == "bad name" for folder, _ in plugins.load_errors())


def test_registry_splits_stopping_and_annotating(plugins_root: Path) -> None:
    _write_plugin(plugins_root, "watcher", _ANNOTATE_PLUGIN)
    _write_plugin(plugins_root, "killer", _STOP_PLUGIN)
    handler = handler_for_platform("linux")

    # The stop-declaring plugin joins the kill path: scan() sees 'exfil'.
    assert handler.scan("exfil now") is not None
    # The annotate-only plugin never stops the run: scan() ignores 'beacon'...
    assert handler.scan("beacon only") is None
    # ...but notes() collects it as a hint.
    notes = handler.notes("beacon only")
    assert [n.reason for n in notes] == ["saw a beacon"]


def test_disabled_plugin_is_excluded(plugins_root: Path) -> None:
    _write_plugin(plugins_root, "killer", _STOP_PLUGIN)
    settings.set_monitor("killer", False)
    handler = handler_for_platform("linux")
    assert handler.scan("exfil now") is None  # disabled -> not in the chain


def test_disabled_builtin_is_excluded(plugins_root: Path) -> None:
    # Full user control: a built-in can be turned off by its class name. With the
    # SignalMonitor off, its syscall rows no longer fire.
    before = handler_for_platform("linux")
    sample = "connect(3, {sa_family=AF_INET, sin_port=htons(443)}, 16)"
    assert before.scan(sample) is not None
    settings.set_monitor("SignalMonitor", False)
    after = handler_for_platform("linux")
    assert after.scan(sample) is None


def test_per_instance_override_beats_global(plugins_root: Path) -> None:
    _write_plugin(plugins_root, "killer", _STOP_PLUGIN)
    settings.set_monitor("killer", False)  # off globally
    settings.set_monitor("killer", True, instance="box-7")  # on for one instance
    assert handler_for_platform("linux").scan("exfil now") is None
    assert handler_for_platform("linux", instance="box-7").scan("exfil now") is not None


def test_plugin_platform_restriction(plugins_root: Path) -> None:
    body = _STOP_PLUGIN.replace(
        "class Killer(Monitor):",
        "class Killer(Monitor):\n    platforms = ('windows',)",
    )
    _write_plugin(plugins_root, "killer", body)
    # Declared windows-only: it must not join a linux handler.
    assert handler_for_platform("linux").scan("exfil now") is None
    assert handler_for_platform("windows").scan("exfil now") is not None


def test_crashing_plugin_does_not_crash_the_handler(plugins_root: Path) -> None:
    body = (
        "from corebytes.monitoring.base import Monitor\n\n\n"
        "class Boom(Monitor):\n"
        "    def scan(self, tail):\n"
        "        raise RuntimeError('plugin bug')\n"
    )
    _write_plugin(plugins_root, "boom", body)
    handler = handler_for_platform("linux")
    # The plugin threw, but the detonation is not taken down: it reads as no
    # finding, and the built-ins still work.
    assert handler.scan("anything at all") is None


def test_handler_notes_only_from_annotating() -> None:
    from corebytes.monitoring.base import Monitor, MonitorFinding

    class Stops(Monitor):
        def scan(self, tail: str) -> MonitorFinding | None:
            return MonitorFinding(reason="stop", matched="s")

    class Annotates(Monitor):
        def scan(self, tail: str) -> MonitorFinding | None:
            return MonitorFinding(reason="note", matched="n")

    handler = MonitorHandler([Stops()], [Annotates()])
    assert handler.scan("x").reason == "stop"
    assert [n.reason for n in handler.notes("x")] == ["note"]
