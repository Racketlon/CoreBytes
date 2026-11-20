"""
Policies tab: per-app companion policies (separate from reusable Profiles).
"""

from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from corebytes.config.configs import GUI_POLICY_INT_FIELDS
from corebytes.gui import audit, service

if TYPE_CHECKING:
    from corebytes.gui.main import Window


class PoliciesTab(QWidget):
    """
    List and edit per-app companion policies.

    The layout mirrors the Profiles tab: a list on the left with Add/Delete,
    and on the right the TOML definition plus an editable field form with a
    Save button. A policy is keyed to an app/file name (e.g. ``firefox-esr``)
    and stored as a ``.trusted`` TOML; editing keeps that marker so it stays
    a policy rather than becoming a reusable profile.

    Args:
        window (Window): The main window that owns this tab.

    """

    def __init__(self, window: "Window"):
        """ """
        super().__init__()
        self.window = window
        self.policies: list[dict] = []
        self.current_name: str | None = None
        self.fields: dict[str, QWidget] = {}
        self._policy_values: dict = {}

        layout = QHBoxLayout(self)
        left = QVBoxLayout()
        left.addWidget(QLabel("Policies apply to one app or file (e.g. firefox-esr)."))
        self.list = QListWidget()
        self.list.currentRowChanged.connect(self.on_select)
        left.addWidget(self.list)

        buttons = QHBoxLayout()
        add = QPushButton("Add …")
        add.clicked.connect(self.add_policy)
        delete = QPushButton("Delete")
        delete.clicked.connect(self.delete_policy)
        buttons.addWidget(add)
        buttons.addWidget(delete)
        left.addLayout(buttons)
        layout.addLayout(left, 1)

        right = QVBoxLayout()
        self.toml = QTextBrowser()
        right.addWidget(self.toml)
        self.form_host = QWidget()
        self.form = QFormLayout(self.form_host)
        right.addWidget(self.form_host)
        save = QPushButton("Save policy")
        save.clicked.connect(self.save_policy)
        right.addWidget(save)
        layout.addLayout(right, 2)

        self.refresh()

    def refresh(self, select: str | None = None) -> None:
        """
        Reload the companion-policy list and keep the selection.

        Args:
            select (str | None): Policy name to select; defaults to the
                current selection or the first row.


        """
        wanted = select or self.current_name
        self.policies = service.app_policies()
        self.list.clear()
        for policy in self.policies:
            label = policy["name"]
            if policy["key"] != label:
                label = f"{label} ({policy['key']})"
            self.list.addItem(label)
        row = next(
            (i for i, policy in enumerate(self.policies) if policy["key"] == wanted),
            0,
        )
        if self.policies:
            self.list.setCurrentRow(row)
        else:
            self.current_name = None
            self.toml.setPlainText("No per-app policies yet. Use Add … to create one.")
            self._clear_form()

    def _clear_form(self) -> None:
        """
        Remove every editor row from the form.
        """
        while self.form.count():
            item = self.form.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self.fields.clear()

    def on_select(self, row: int) -> None:
        """
        Show the TOML and editable fields of the policy at ``row``.

        Args:
            row (int): Index in the policy list.


        """
        if row < 0 or row >= len(self.policies):
            return
        policy = self.policies[row]
        self.current_name = policy["key"]
        self.toml.setPlainText(policy["toml"])
        self._build_form(policy)
        audit.log_action("app_policy_viewed", policy=self.current_name)

    def _build_form(self, policy: dict) -> None:
        """
        Build one editor row per policy field.

        Args:
            policy (dict): The policy entry from the service.


        """
        self._clear_form()
        self._policy_values = policy["values"]
        for key, value in self._policy_values.items():
            if isinstance(value, bool):
                widget = QCheckBox()
                widget.setChecked(value)
            elif isinstance(value, list):
                widget = QLineEdit(", ".join(str(item) for item in value))
            else:
                widget = QLineEdit(str(value))
            self.fields[key] = widget
            self.form.addRow(key, widget)

    def _values(self) -> dict:
        """
        Read the editor rows back into policy values.

        Returns:
            dict: Values ready for ``service.save_app_policy_values``.

        Raises:
            ValueError: When a numeric field is not a whole number.

        """
        values: dict = {}
        for key, widget in self.fields.items():
            if isinstance(widget, QCheckBox):
                values[key] = widget.isChecked()
            else:
                raw = widget.text().strip()
                if key in GUI_POLICY_INT_FIELDS:
                    try:
                        values[key] = int(raw or 0)
                    except ValueError as exc:
                        raise ValueError(f"{key} must be a whole number") from exc
                elif isinstance(self._policy_values.get(key), list):
                    values[key] = [
                        item.strip() for item in raw.split(",") if item.strip()
                    ]
                else:
                    values[key] = raw
        return values

    def add_policy(self) -> None:
        """
        Create a companion policy from an app name and a saved profile.


        """
        name, ok = QInputDialog.getText(
            self,
            "Add app policy",
            "App or file name (the command stem, e.g. firefox-esr):",
        )
        if not ok or not name.strip():
            return
        profiles = service.list_profiles()
        profile_names = [profile["name"] for profile in profiles]
        if not profile_names:
            QMessageBox.warning(self, "CoreBytes", "Create a profile first.")
            return
        profile, ok = QInputDialog.getItem(
            self, "Add app policy", "Use values from profile:", profile_names, 0, False
        )
        if not ok or not profile:
            return
        audit.log_action("app_policy_add_request", app=name.strip(), profile=profile)
        try:
            path = service.save_app_policy(name.strip(), profile)
        except Exception as exc:
            QMessageBox.warning(self, "CoreBytes", f"Could not save app policy: {exc}")
            return
        self.refresh(select=path.stem)
        self.window.refresh_profiles()
        self.window.status_message(f"Saved app policy: {path.name!r}")

    def save_policy(self) -> None:
        """
        Persist the edited values of the selected policy.


        """
        if not self.current_name:
            return
        try:
            values = self._values()
        except ValueError as exc:
            QMessageBox.warning(self, "CoreBytes", str(exc))
            return
        audit.log_action(
            "app_policy_save_request", policy=self.current_name, values=values
        )
        try:
            # The app key (file stem) never changes here - only the friendly
            # TOML name does. Renaming the stem would detach the policy from
            # the app (e.g. firefox-esr would no longer find it).
            path = service.save_app_policy_values(self.current_name, values)
        except Exception as exc:
            QMessageBox.warning(self, "CoreBytes", f"Could not save policy: {exc}")
            return
        self.refresh(select=path.stem)
        self.window.refresh_profiles()
        self.window.status_message(f"Saved app policy {path.name!r}.")

    def delete_policy(self) -> None:
        """
        Delete the selected companion policy after confirmation.


        """
        if not self.current_name:
            return
        answer = QMessageBox.question(
            self,
            "Delete app policy",
            f"Delete the policy for '{self.current_name}'?\n\n"
            "The app will fall back to its intent default on the next run.",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        name = self.current_name
        audit.log_action("app_policy_delete", policy=name)
        service.delete_app_policy(name)
        self.current_name = None
        self.refresh()
        self.window.refresh_profiles()
        self.window.status_message(f"Deleted app policy for {name!r}.")
