"""
Policy tab: read-only built-in profiles and editable custom profiles.
"""

from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from corebytes.config.configs import (
    GUI_POLICY_INT_FIELDS,
    GUI_PROFILE_BASE,
    GUI_PROFILE_SUGGESTION,
)
from corebytes.gui import audit, service

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class PolicyTab(QWidget):
    """
    Show shipped profiles and manage user-created ones.

    Args:
        window (Window): The main window that owns this tab.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        self.profiles: list[dict] = []
        self.fields: dict[str, QWidget] = {}
        self.current_name: str | None = None

        layout = QHBoxLayout(self)
        left = QVBoxLayout()
        self.list = QListWidget()
        self.list.currentRowChanged.connect(self.on_select)
        left.addWidget(self.list)
        buttons = QHBoxLayout()
        new = QPushButton("New custom …")
        new.clicked.connect(self.new_profile)
        delete = QPushButton("Delete")
        delete.clicked.connect(self.delete_profile)
        buttons.addWidget(new)
        buttons.addWidget(delete)
        left.addLayout(buttons)
        layout.addLayout(left, 1)

        right = QVBoxLayout()
        self.toml = QTextBrowser()
        right.addWidget(self.toml)
        self.form_host = QWidget()
        self.form = QFormLayout(self.form_host)
        right.addWidget(self.form_host)
        save = QPushButton("Save profile")
        save.clicked.connect(self.save_profile)
        right.addWidget(save)
        layout.addLayout(right, 2)

        self.refresh()

    def refresh(self, select: str | None = None) -> None:
        """
        Reload the profile list and restore the selected name.

        Args:
            select (str | None): Profile name to select. Defaults to the
                current selection or the first row.


        """
        wanted = select or self.current_name
        self.profiles = service.list_profiles()
        self.list.clear()
        for profile in self.profiles:
            suffix = " (built-in)" if profile["builtin"] else ""
            self.list.addItem(profile["name"] + suffix)
        row = next(
            (i for i, profile in enumerate(self.profiles) if profile["name"] == wanted),
            0,
        )
        if self.profiles:
            self.list.setCurrentRow(row)

    def on_select(self, row: int) -> None:
        """
        Render the profile at the given row.

        Args:
            row (int): Index in the profile list.


        """
        if row < 0 or row >= len(self.profiles):
            return
        profile = self.profiles[row]
        self.current_name = profile["name"]
        self.toml.setPlainText(profile["toml"])
        self._build_form(profile)
        audit.log_action("profile_viewed", profile=self.current_name)

    def _build_form(self, profile: dict) -> None:
        """
        Build one editor row per policy field.

        Args:
            profile (dict): The profile entry from the service.


        """
        while self.form.count():
            item = self.form.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self.fields.clear()
        locked = profile["builtin"]
        for key, value in profile["values"].items():
            if isinstance(value, bool):
                widget = QCheckBox()
                widget.setChecked(value)
            elif isinstance(value, list):
                widget = QLineEdit(", ".join(str(item) for item in value))
            else:
                widget = QLineEdit(str(value))
            widget.setEnabled(not locked)
            self.fields[key] = widget
            self.form.addRow(key, widget)

    def _values(self) -> dict:
        """
        Read the editor rows back into policy values.

        Returns:
            dict: Values ready for :func:`corebytes.gui.service.save_profile`.

        """
        values: dict = {}
        for key, widget in self.fields.items():
            if isinstance(widget, QCheckBox):
                values[key] = widget.isChecked()
            else:
                raw = widget.text().strip()
                if key in GUI_POLICY_INT_FIELDS:
                    # QLineEdit always yields str; leaving the numeric caps
                    # as strings made Policy.__post_init__ compare str < 0.
                    try:
                        values[key] = int(raw or 0)
                    except ValueError as exc:
                        raise ValueError(f"{key} must be a whole number") from exc
                elif isinstance(getattr(self, "_profile_values", {}).get(key), list):
                    values[key] = [
                        item.strip() for item in raw.split(",") if item.strip()
                    ]
                else:
                    values[key] = raw
        return values

    def new_profile(self) -> None:
        """
        Create a custom profile from the configured base profile.


        """
        name, ok = QInputDialog.getText(
            self,
            "New custom profile",
            f"Name (built-ins {', '.join(service.RESERVED_PROFILES)} are reserved):",
            text=GUI_PROFILE_SUGGESTION,
        )
        if not ok or not name.strip():
            return
        audit.log_action(
            "profile_create_request", name=name.strip(), base=GUI_PROFILE_BASE
        )
        try:
            validated = service.validate_profile_name(name)
            base = next(p for p in self.profiles if p["name"] == GUI_PROFILE_BASE)
            values = dict(base["values"])
            values["name"] = validated
            service.save_profile(validated, values)
        except (ValueError, StopIteration) as exc:
            QMessageBox.warning(self, "CoreBytes", str(exc))
            return
        self.refresh(select=validated)
        self.window.refresh_profiles()
        self.window.status_message(f"Created profile {validated}.")

    def save_profile(self) -> None:
        """
        Persist the selected custom profile.


        """
        if not self.current_name:
            return
        profile = next(
            (p for p in self.profiles if p["name"] == self.current_name), None
        )
        if profile is None:
            return
        self._profile_values = profile["values"]
        values = self._values()
        new_name = str(values.get("name") or self.current_name)
        if profile["builtin"] and new_name == self.current_name:
            QMessageBox.information(
                self,
                "CoreBytes",
                "Built-in profiles are read-only. Enter a new name to save a copy.",
            )
            return
        audit.log_action(
            "profile_save_request", profile=self.current_name, values=values
        )
        try:
            path = service.rename_profile(self.current_name, new_name, values)
        except Exception as exc:
            audit.log_action(
                "profile_save_error", profile=self.current_name, error=str(exc)
            )
            QMessageBox.warning(self, "CoreBytes", f"Could not save profile: {exc}")
            return
        audit.log_action("profile_saved", profile=path.stem)
        self.refresh(select=path.stem)
        self.window.refresh_profiles()
        self.window.status_message(f"Saved profile {path.stem}.")

    def delete_profile(self) -> None:
        """
        Delete the selected custom profile after confirmation.


        """
        if not self.current_name:
            return
        profile = next(
            (p for p in self.profiles if p["name"] == self.current_name), None
        )
        if profile is None or profile["builtin"]:
            return
        answer = QMessageBox.question(
            self, "Delete profile", f"Delete custom profile '{self.current_name}'?"
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        audit.log_action("profile_delete", profile=self.current_name)
        service.delete_profile(self.current_name)
        self.refresh()
        self.window.refresh_profiles()
