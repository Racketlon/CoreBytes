"""
Settings tab: GUI defaults, AI model, API keys, and the shared user settings.

The detection/timeout tunables and the custom-monitoring list shown here are the
GUI view of the very same ``~/.corebytes/settings.json`` and ``~/.corebytes/
monitor/`` that ``corebytes settings`` edits (CLAUDE.md invariant 6). The CLI and
this tab are two front doors onto one store; neither can reach a confinement knob
because both go through the curated allowlist in ``config.settings``.
"""

from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from corebytes.config import configs, settings
from corebytes.config.configs import GUI_THEMES
from corebytes.config.env import Env
from corebytes.monitoring import monitor_config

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
        # The user's custom monitorings (~/.corebytes/monitor/), read-only here.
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
        """Build the read-only custom-monitoring list.

        Returns:
            QGroupBox: The "Custom monitorings" box with the list widget and a
            short explanatory label.
        """
        box = QGroupBox("Custom monitorings")
        box_layout = QVBoxLayout(box)
        box_layout.addWidget(
            QLabel(
                "Declarative rules from ~/.corebytes/monitor/ (data, never code). "
                "They only add detection; they never relax the sandbox."
            )
        )
        self.monitors_list = QListWidget()
        box_layout.addWidget(self.monitors_list)
        return box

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

    def refresh_monitors(self) -> None:
        """Repopulate the custom-monitoring list from ~/.corebytes/monitor/.

        Never raises: a broken monitor folder shows as an empty/annotated list,
        never an exception during construction.
        """
        self.monitors_list.clear()
        try:
            monitors = monitor_config.load_custom_monitors()
            errors = monitor_config.load_errors()
        except Exception:
            return
        if not monitors and not errors:
            self.monitors_list.addItem("(no custom monitorings)")
            return
        for mon in monitors:
            state = "on " if mon.enabled else "off"
            self.monitors_list.addItem(
                f"[{state}] {mon.name} ({mon.platform}, {','.join(mon.intents)})"
                f" - {mon.reason}"
            )
        for path, message in errors:
            self.monitors_list.addItem(f"[INVALID] {path.name}: {message}")
