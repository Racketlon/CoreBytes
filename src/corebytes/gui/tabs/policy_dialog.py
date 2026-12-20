"""
Compact policy editor opened from the Home tab.
"""

from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

from corebytes.config.configs import GUI_POLICY_INT_FIELDS
from corebytes.gui import audit, service


class PolicyDialog(QDialog):
    """
    Choose a profile, edit its fields and save it.

    Args:
        parent (QWidget): The Home tab that opened the dialog.

    """

    def __init__(
        self,
        parent: QWidget,
        app_name: str | None = None,
        app_path: Path | None = None,
    ):
        """
        Args:
            parent (QWidget): The tab that opened the dialog.
            app_name (str | None): App key when editing a companion policy.
            app_path (Path | None): The resolved target path the policy is for.
                Bound into the .trusted marker so the saved policy is actually
                trusted at run time instead of being clamped to detonate. Needed
                for a file selected by path (e.g. chrome.exe) that is not on
                PATH, where the stem alone cannot be hashed.
        """
        super().__init__(parent)
        self.setWindowTitle("Configure sandbox policy")
        self.resize(420, 560)
        self.app_name = app_name
        self.app_path = app_path
        if app_name:
            # Editing a companion policy for an app. Match by the app key
            # (file stem), not the friendly TOML name. When none exists yet,
            # seed the form from the detonate defaults so saving creates one.
            found = [p for p in service.app_policies() if p.get("key") == app_name]
            if found:
                self.profiles = found
            else:
                base = next(
                    (p for p in service.list_profiles() if p["name"] == "detonate"),
                    service.list_profiles()[0],
                )
                values = dict(base["values"])
                values["name"] = app_name
                self.profiles = [
                    {
                        "name": app_name,
                        "key": app_name,
                        "builtin": False,
                        "values": values,
                        "toml": "",
                    }
                ]
        else:
            self.profiles = service.list_profiles()
        self.fields: dict[str, QWidget] = {}
        self._profile_values: dict = {}

        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel(
                f"Edit the policy for '{app_name}'."
                if app_name
                else "Pick a shipped or custom profile, then adjust the values."
            )
        )

        self.profile = QComboBox()
        for profile in self.profiles:
            suffix = " (built-in)" if profile["builtin"] else ""
            self.profile.addItem(profile["name"] + suffix)
        self.profile.currentIndexChanged.connect(self.on_select)
        if not app_name:  # an app policy is already selected by its name
            layout.addWidget(self.profile)

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText(
            "New profile name when creating from a built-in"
        )
        layout.addWidget(self.name_edit)

        self.form_host = QWidget()
        self.form = QFormLayout(self.form_host)
        layout.addWidget(self.form_host)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        if self.profiles:
            self.on_select(0)

    def on_select(self, index: int) -> None:
        """
        Build the editor fields for the selected profile.

        Args:
            index (int): Index in the profile combo.


        """
        if index < 0 or index >= len(self.profiles):
            return
        profile = self.profiles[index]
        audit.log_action("policy_dialog_profile_viewed", profile=profile["name"])
        self._profile_values = profile["values"]
        self.name_edit.setText("" if profile["builtin"] else profile["name"])
        while self.form.count():
            item = self.form.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self.fields.clear()
        for key, value in self._profile_values.items():
            if key == "name":
                # The name is controlled by name_edit (or the app key); an
                # editable row would leak a reserved built-in name into the
                # saved values and raise "Profile name must not be empty...".
                continue
            if isinstance(value, bool):
                widget = QCheckBox()
                widget.setChecked(value)
            elif isinstance(value, list):
                widget = QLineEdit(", ".join(str(item) for item in value))
            else:
                widget = QLineEdit(str(value))
            self.fields[key] = widget
            self.form.addRow(key, widget)

    def values(self) -> dict:
        """
        Read the editor fields back into policy values.

        Returns:
            dict: The edited values including the chosen name.

        """
        values: dict = {}
        for key, widget in self.fields.items():
            if key == "name":
                continue
            if isinstance(widget, QCheckBox):
                values[key] = widget.isChecked()
            else:
                raw = widget.text().strip()
                if key in GUI_POLICY_INT_FIELDS:
                    try:
                        values[key] = int(raw or 0)
                    except ValueError as exc:
                        raise ValueError(f"{key} must be a whole number") from exc
                elif isinstance(self._profile_values.get(key), list):
                    values[key] = [
                        item.strip() for item in raw.split(",") if item.strip()
                    ]
                else:
                    values[key] = raw
        typed = self.name_edit.text().strip()
        if typed:
            values["name"] = typed
        return values

    def save(self) -> None:
        """
        Persist the edited profile and close the dialog.


        """
        index = self.profile.currentIndex()
        profile = self.profiles[index]
        try:
            values = self.values()
        except ValueError as exc:
            QMessageBox.warning(self, "CoreBytes", str(exc))
            return
        new_name = str(values.get("name") or "")
        if not new_name:
            QMessageBox.warning(
                self, "CoreBytes", "Enter a new name to save a custom profile."
            )
            return
        audit.log_action(
            "policy_dialog_save_request",
            source=profile["name"],
            new_name=new_name,
            values=values,
        )
        try:
            if self.app_name:
                service.save_app_policy_values(
                    self.app_name, values, app_path=self.app_path
                )
            elif profile["builtin"] or new_name != profile["name"]:
                service.rename_profile(profile["name"], new_name, values)
            else:
                service.save_profile(profile["name"], values)
        except Exception as exc:
            audit.log_action(
                "policy_dialog_save_error", source=profile["name"], error=str(exc)
            )
            QMessageBox.warning(self, "CoreBytes", f"Could not save profile: {exc}")
            return
        audit.log_action(
            "policy_dialog_saved", source=profile["name"], profile=new_name
        )
        self.saved_name = new_name
        self.accept()
