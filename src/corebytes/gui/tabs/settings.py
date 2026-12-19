"""
Settings tab: GUI defaults, AI model, API keys, and the shared user settings.

The detection/timeout tunables and the runtime-monitor list shown here are the
GUI view of the very same ``~/.corebytes/settings.json`` and
``~/.corebytes/monitors/`` that ``corebytes settings`` edits (CLAUDE.md invariant
6). The CLI and this tab are two front doors onto one store; neither can reach a
confinement knob because both go through the curated allowlist in
``config.settings``. Toggling a monitor off here reduces detection sensitivity,
never what the sandbox allows.
"""

import sys
from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from corebytes.config import configs, settings
from corebytes.config.configs import GUI_THEMES
from corebytes.config.env import Env

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class SettingsTab(QWidget):
    """
    Preferences shared with the CLI through the user ``.env`` and settings file.

    Args:
        window (Window): The main window that owns this tab.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.use_osint = QCheckBox("Enable reputation lookups by default")
        self.use_dynamic = QCheckBox("Enable Hybrid Analysis by default")
        self.start_tray = QCheckBox("Start minimized to the system tray")
        self.notify_finished = QCheckBox("Notify when analysis or sandbox finishes")
        self.model = QLineEdit()
        self.theme = QComboBox()
        self.theme.addItems(GUI_THEMES)
        form.addRow(self.use_osint)
        form.addRow(self.use_dynamic)
        form.addRow(self.start_tray)
        form.addRow(self.notify_finished)
        form.addRow("AI model", self.model)
        form.addRow("Theme", self.theme)

        env = Env()
        self.vt_key = QLineEdit(env.get_env_key("VIRUSTOTAL_API_KEY"))
        self.vt_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.ha_key = QLineEdit(env.get_env_key("HYBRID_ANALYSIS_API_KEY"))
        self.ha_key.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("VirusTotal key", self.vt_key)
        form.addRow("Hybrid Analysis key", self.ha_key)
        layout.addLayout(form)

        # Detection & timeout tunables - the GUI view of `corebytes settings`.
        layout.addWidget(self._build_tunables())
        # Runtime monitors (built-ins + ~/.corebytes/monitors/ plugins), each
        # with a global on/off checkbox.
        layout.addWidget(self._build_monitors())

        save = QPushButton("Save settings")
        save.clicked.connect(self.window.save_settings)
        layout.addWidget(save)
        layout.addStretch(1)

        # Fill the tunable controls and monitor list from the stored values.
        self.load_tunables()
        self.refresh_monitors()

    def _build_tunables(self) -> QGroupBox:
        """Build one bounded spin control per allowlisted setting, grouped.

        Returns:
            QGroupBox: The "Detection & timeouts" box, with ``self.tunables``
            mapping each setting id to its editor widget.
        """
        box = QGroupBox("Detection && timeouts")
        box_form = QFormLayout(box)
        # id -> the spin widget, so save_tunables can read each back.
        self.tunables: dict[str, QDoubleSpinBox | QSpinBox] = {}
        for spec in settings.REGISTRY:
            if spec.kind == "float":
                widget: QDoubleSpinBox | QSpinBox = QDoubleSpinBox()
                widget.setDecimals(2)
                widget.setSingleStep(0.1)
            else:
                widget = QSpinBox()
            # The spec bounds become the control's range, so the GUI can never
            # submit an out-of-range value (the allowlist stays authoritative).
            if spec.minimum is not None:
                widget.setMinimum(spec.minimum)
            if spec.maximum is not None:
                widget.setMaximum(spec.maximum)
            widget.setToolTip(spec.help)
            self.tunables[spec.id] = widget
            box_form.addRow(spec.id, widget)
        return box

    def _build_monitors(self) -> QGroupBox:
        """Build the runtime-monitor list with a global on/off checkbox each.

        Returns:
            QGroupBox: The "Runtime monitors" box with the checkable list widget
            and a short explanatory label.
        """
        box = QGroupBox("Runtime monitors")
        box_layout = QVBoxLayout(box)
        box_layout.addWidget(
            QLabel(
                "Built-in monitors and your own plugins from "
                "~/.corebytes/monitors/<Name>/. Tick to enable globally; a plugin "
                "stops a run only if it declares stop(). Turning one off reduces "
                "detection, never the sandbox's limits."
            )
        )
        self.monitors_list = QListWidget()
        # Reentrancy guard: setCheckState during a refresh must not be mistaken
        # for a user click and written back.
        self._monitors_loading = False
        self.monitors_list.itemChanged.connect(self._on_monitor_toggled)
        box_layout.addWidget(self.monitors_list)
        return box

    def _on_monitor_toggled(self, item: QListWidgetItem) -> None:
        """Persist a monitor's global on/off state when the user ticks it.

        Args:
            item (QListWidgetItem): The toggled row; its data holds the monitor
                name, or None for a non-toggleable (error/info) row.

        Returns:
            None.
        """
        if self._monitors_loading:
            return
        name = item.data(Qt.ItemDataRole.UserRole)
        if not name:
            return
        enabled = item.checkState() == Qt.CheckState.Checked
        try:
            settings.set_monitor(str(name), enabled)
        except (settings.SettingsError, OSError):
            # A write failure must not crash the tab; the next refresh re-reads
            # the true stored state (fail closed, invariant 8).
            self.refresh_monitors()

    def load_tunables(self) -> None:
        """Fill the tunable controls from the stored settings (or defaults).

        Never raises: a problem reading settings leaves the shipped default
        showing (fail closed), so it is safe to call during window construction.
        """
        for spec in settings.REGISTRY:
            widget = self.tunables.get(spec.id)
            if widget is None:
                continue
            try:
                default = getattr(configs, spec.config_key)
                value = settings.get_value(spec.id, default)
                widget.setValue(value)
            except Exception:
                # A bad value or missing config attr must not break the tab.
                continue

    def save_tunables(self) -> list[str]:
        """Persist every tunable control back to the shared settings file.

        Returns:
            list[str]: Human-readable messages for any value that could not be
            saved (empty on full success). The controls are range-bounded, so
            this is normally empty; it still reports an unexpected write error.
        """
        errors: list[str] = []
        for spec in settings.REGISTRY:
            widget = self.tunables.get(spec.id)
            if widget is None:
                continue
            try:
                settings.set_value(spec.id, widget.value())
            except (settings.SettingsError, OSError) as exc:
                errors.append(str(exc))
        return errors

    def _add_monitor_row(self, name: str, label: str, *, toggleable: bool) -> None:
        """Add one monitor row to the list, checkable or informational.

        Args:
            name (str): The monitor id to persist on toggle (ignored when the row
                is not toggleable).
            label (str): The text to show.
            toggleable (bool): True for a real monitor the user may enable/disable;
                False for an info/error line.

        Returns:
            None.
        """
        item = QListWidgetItem(label)
        if toggleable:
            item.setData(Qt.ItemDataRole.UserRole, name)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            checked = settings.monitor_enabled(name)
            item.setCheckState(
                Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
            )
        else:
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsUserCheckable)
        self.monitors_list.addItem(item)

    def refresh_monitors(self) -> None:
        """Repopulate the runtime-monitor list (built-ins + plugins + errors).

        Never raises: a broken monitor folder shows as an annotated, read-only
        row, never an exception during construction. The reentrancy guard keeps
        the programmatic check-state writes here from being saved back.
        """
        self._monitors_loading = True
        try:
            self.monitors_list.clear()
            platform = {"linux": "linux", "win32": "windows", "darwin": "macos"}.get(
                sys.platform
            )
            try:
                from corebytes.monitoring.registry import detectors_for_platform

                builtins = (
                    [type(d).__name__ for d in detectors_for_platform(platform)]
                    if platform
                    else []
                )
            except Exception:
                builtins = []
            for name in builtins:
                self._add_monitor_row(name, f"{name}  (built-in)", toggleable=True)
            try:
                from corebytes.monitoring.plugins import load_errors, load_plugins

                plugins = load_plugins()
                errors = load_errors()
            except Exception:
                plugins, errors = [], []
            for mon in plugins:
                authority = "can stop" if mon.stops else "annotate-only"
                self._add_monitor_row(
                    mon.name, f"{mon.name}  (plugin, {authority})", toggleable=True
                )
            for folder, message in errors:
                self._add_monitor_row(
                    folder, f"[INVALID] {folder}: {message}", toggleable=False
                )
            if not builtins and not plugins and not errors:
                self._add_monitor_row("", "(no monitors found)", toggleable=False)
        finally:
            self._monitors_loading = False
