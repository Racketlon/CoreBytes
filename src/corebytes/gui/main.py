"""
CoreBytes GUI — the PySide6 desktop shell.

The GUI is a view over the CLI's services (see gui/service.py). It owns no
analysis or sandbox logic; the only security-relevant interaction it adds
is the interactive confirmation before a detonation. Each tab lives in its
own module under gui/tabs/ and is wired here.
"""

import html
import os
import sys
import threading
import traceback
from pathlib import Path

from PySide6.QtCore import QLockFile, QThreadPool, QTimer
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtGui import (
    QAction,
    QColor,
    QFont,
    QIcon,
    QTextBlockFormat,
    QTextCursor,
)
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QInputDialog,
    QMainWindow,
    QMenu,
    QMessageBox,
    QSystemTrayIcon,
    QTabWidget,
    QTableWidgetItem,
)

from corebytes.config.configs import (
    GUI_FONT_FAMILY,
    GUI_FONT_SIZE,
    GUI_NOTIFICATION_MS,
    GUI_PROCESS_REFRESH_MS,
    GUI_SETTINGS_DEFAULTS,
    GUI_TAB_NAMES,
    GUI_WINDOW_SIZE,
)
from corebytes.config.constants import LOGO_CANDIDATES
from corebytes.config.env import Env
from corebytes.gui import audit, formatting, service, tabs, theme
from corebytes.gui.workers import FunctionWorker


def resource_path(relative_path: str) -> str:
    """
    Resolve a resource in a source checkout and in a PyInstaller bundle.

    Args:
        relative_path (str): Path relative to the repository or bundle root.

    Returns:
        str: Absolute path of the resource.

    """
    try:
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)


def app_icon() -> QIcon:
    """
    Load the first available logo from the configured candidates.

    Returns:
        QIcon: The window and tray icon; empty when no logo file exists.

    """
    for name in LOGO_CANDIDATES:
        path = resource_path(name)
        if os.path.isfile(path):
            return QIcon(path)
    return QIcon()


def result_summary(result) -> dict:
    """
    Reduce a service result to loggable fields.

    Args:
        result: A service result, usually an AnalysisReport or list.

    Returns:
        dict: Short values safe to write to the action log.

    """
    if result is None:
        return {"type": "None"}
    if isinstance(result, list):
        return {"type": "list", "count": len(result)}
    return {
        "type": type(result).__name__,
        "file": getattr(result, "path", ""),
        "verdict": getattr(result, "verdict", ""),
        "findings": getattr(result, "findings", []),
        "backend": (
            getattr(result, "sandbox").backend
            if getattr(result, "sandbox", None)
            else ""
        ),
    }


class Window(QMainWindow):
    """
    Main window owning the tabs, tray and background workers.



    """

    def __init__(self):
        """ """
        super().__init__()
        self.resize(*GUI_WINDOW_SIZE)
        self.setWindowTitle("CoreBytes")
        self.setAcceptDrops(True)
        self.last_report = None
        self.analysis_cancel = threading.Event()
        self.notify_finished = True
        self.ai_answer_started = False
        self.ai_answer_start = 0
        self.ai_answer_buffer: list[str] = []
        # PySide6 drops a QRunnable once its last Python reference goes away,
        # which can swallow its finished signal. Keep workers alive until the
        # result (or error) has been delivered to the UI.
        self.active_workers: list = []

        icon = app_icon()
        self.setWindowIcon(icon)

        self.home = tabs.home.HomeTab(self)
        self.analysis = tabs.analysis.AnalysisTab(self)
        self.policies = tabs.policies.PoliciesTab(self)
        self.policy = tabs.policy.PolicyTab(self)
        self.processes = tabs.processes.ProcessesTab(self)
        self.report = tabs.report.ReportTab()
        self.cache_tab = tabs.cache.CacheTab()
        self.investigation = tabs.investigation.InvestigationTab(self)
        self.settings = tabs.settings.SettingsTab(self)
        self.settings.theme.currentTextChanged.connect(self.on_theme_changed)
        self.help = tabs.help.HelpTab()

        self.tabs = QTabWidget()
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)
        tab_widgets = (
            self.home,
            self.analysis,
            self.policies,
            self.policy,
            self.processes,
            self.report,
            self.cache_tab,
            self.investigation,
            self.settings,
            self.help,
        )
        for name, widget in zip(GUI_TAB_NAMES, tab_widgets):
            self.tabs.addTab(widget, name)
        self.setCentralWidget(self.tabs)
        self.tabs.currentChanged.connect(self.on_tab_changed)
        audit.log_action("app_start", tabs=list(GUI_TAB_NAMES))
        self.load_settings()

        self.tray_icon = QSystemTrayIcon(icon, self)
        self.tray_icon.activated.connect(self.on_tray_icon_activated)
        menu = QMenu()
        show = QAction("Show CoreBytes", self)
        show.triggered.connect(self.show_window)
        menu.addAction(show)
        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(QApplication.quit)
        menu.addAction(quit_action)
        self.tray_icon.setContextMenu(menu)
        self.tray_icon.show()

        # Keep instance state and the policy folders current without a
        # manual Refresh. The signature check makes the policy refresh
        # silent: an unchanged folder never rebuilds the editors.
        self.profile_signature = service.profile_signature()
        self.refresh_timer = QTimer(self)
        self.refresh_timer.setInterval(GUI_PROCESS_REFRESH_MS)
        self.refresh_timer.timeout.connect(self.on_refresh_tick)
        self.refresh_timer.start()

        service.repair_cache_flags()
        self.refresh_processes()
        if self.settings.start_tray.isChecked():
            self.hide()

    def run_worker(
        self,
        function,
        *args,
        on_finished,
        label: str = "",
        show_progress: bool = False,
        on_chunk=None,
        on_trace=None,
        on_pid=None,
        log_to_output: bool = True,
        silent: bool = False,
        **kwargs,
    ):
        """
        Start one service function in the global thread pool.

        Args:
            function (Callable): The service function to call.
            *args: Positional arguments for the function.
            on_finished (Callable): Slot receiving the function result.
            label (str): Initial message shown in the status bar and log.
            show_progress (bool): Forward stage messages from the service.
            on_chunk (Callable[[str], None] | None): Receives streamed text
                chunks, e.g. live AI answers.
            on_trace (Callable[[str], None] | None): Receives live sandbox
                trace lines.
            log_to_output (bool): Mirror the start label into the analysis
                log; refresh workers keep this off.
            **kwargs: Keyword arguments for the function.

        Returns:
            FunctionWorker: The worker that was started.

        """
        if show_progress or on_chunk or on_trace or on_pid:
            holder = {}

            if show_progress:

                def emit_progress(message, holder=holder):
                    """
                    Forward a service progress message to the UI.
                    """
                    holder["worker"].signals.started.emit(str(message))

                kwargs["progress"] = emit_progress

            if on_chunk:

                def emit_chunk(text, holder=holder):
                    """
                    Forward one streamed service chunk to the UI.
                    """
                    holder["worker"].signals.chunk.emit(str(text))

                kwargs["stream"] = emit_chunk

            if on_trace:

                def emit_trace(text, holder=holder):
                    """
                    Forward one live trace line to the UI.
                    """
                    holder["worker"].signals.trace.emit(str(text))

                kwargs["trace_consumer"] = emit_trace

            if on_pid:

                def emit_pid(pid, holder=holder):
                    """
                    Forward a live sample PID to the UI.
                    """
                    holder["worker"].signals.pid.emit(int(pid))

                kwargs["pid_consumer"] = emit_pid

            worker = FunctionWorker(function, *args, label=label, **kwargs)
            holder["worker"] = worker
        else:
            worker = FunctionWorker(function, *args, label=label, **kwargs)

        def started(message):
            """
            Show the start message in the status bar and log.
            """
            if not silent:
                self.status_message(message)
            if log_to_output:
                self.analysis.log.append(f"[gui] {message}")

        function_name = getattr(function, "__name__", str(function))

        def finished(result):
            """
            Log the worker result and hand it to the tab callback.
            """
            if not silent:
                audit.log_action(
                    "worker_done",
                    function=function_name,
                    result=result_summary(result),
                )
            on_finished(result)

        worker.signals.started.connect(started)
        worker.signals.finished.connect(finished)
        worker.signals.error.connect(self.on_error)
        if on_chunk is not None:
            worker.signals.chunk.connect(on_chunk)
        if on_trace is not None:
            worker.signals.trace.connect(on_trace)
        if on_pid is not None:
            worker.signals.pid.connect(on_pid)
        self.active_workers.append(worker)
        worker.signals.finished.connect(
            lambda _result=None, worker=worker: self._forget_worker(worker)
        )
        worker.signals.error.connect(
            lambda _msg="", worker=worker: self._forget_worker(worker)
        )
        if not silent:
            audit.log_action(
                "worker_start",
                function=function_name,
                label=label,
                args=[str(arg)[:160] for arg in args[:2]],
            )
        QThreadPool.globalInstance().start(worker)
        return worker

    def _forget_worker(self, worker) -> None:
        """
        Release a finished worker after its result reached the UI.

        Args:
            worker (FunctionWorker): The worker to drop from the keep-alive
                list.


        """
        if worker in self.active_workers:
            self.active_workers.remove(worker)

    def on_error(self, message: str) -> None:
        """
        Show a worker error or a user-requested stop.

        Args:
            message (str): Error text emitted by the worker.


        """
        self.analysis.stop.setEnabled(False)
        self.processes.cleanup_button.setEnabled(True)
        audit.log_action("worker_error", message=str(message))
        if self.ai_answer_started and self.ai_answer_buffer:
            # An error after a streamed chunk must not leave a one-word
            # answer on screen; render what actually arrived.
            self.on_ai_answer("".join(self.ai_answer_buffer))
        if "stopped by user" in str(message).lower():
            self.analysis.log.append("[cancelled] Analysis stopped.")
            self.status_message("Analysis stopped.")
            return
        self.status_message(f"Error: {message}")
        self.analysis.log.append(f"[error] {message}")
        self.notify(
            "CoreBytes error",
            str(message)[:160],
            QSystemTrayIcon.MessageIcon.Warning,
        )

    def on_tab_changed(self, index: int) -> None:
        """
        Record which tab the user opened.

        Args:
            index (int): Index in the tab widget.


        """
        name = GUI_TAB_NAMES[index] if 0 <= index < len(GUI_TAB_NAMES) else str(index)
        audit.log_action("tab_changed", tab=name)

    def status_message(self, message: str) -> None:
        """
        Mirror one status line into the status bar and the Home tab.

        Args:
            message (str): Text to show.


        """
        self.statusBar().showMessage(str(message))
        self.home.status.setText(str(message))
        audit.log_action("status", message=str(message))

    def notify(
        self,
        title: str,
        message: str,
        icon=QSystemTrayIcon.MessageIcon.Information,
    ) -> None:
        """
        Show a desktop notification for a finished job, if enabled.

        This is most useful when CoreBytes starts in the tray: the result is
        visible even though no window is open. A disabled or unavailable tray
        only skips the popup; the action log still records the event.

        Args:
            title (str): Short notification headline.
            message (str): One-line result text.
            icon (QSystemTrayIcon.MessageIcon): Information or Warning bubble.


        """
        if not self.notify_finished:
            return
        audit.log_action("notification", title=title, message=message)
        if self.tray_icon.isVisible() and self.tray_icon.supportsMessages():
            self.tray_icon.showMessage(title, message, icon, GUI_NOTIFICATION_MS)

    def selected_target(self):
        """
        Resolve the Home input into a file or command target.

        Returns:
            Target | None: The resolved target, or None after a warning.

        """
        raw = self.home.file_edit.text().strip()
        try:
            target = service.prepare_target(raw)
        except ValueError as exc:
            audit.log_action("target_rejected", input=raw, reason=str(exc))
            QMessageBox.warning(self, "CoreBytes", str(exc))
            return None
        audit.log_action(
            "target_resolved",
            input=raw,
            path=str(target.path),
            intent=target.intent,
            key=target.key,
        )
        return target

    def start_analysis(self) -> None:
        """
        Start analysis stages for the Home target and show the Analysis tab.


        """
        target = self.selected_target()
        if target is None:
            return
        path = target.path
        audit.log_action(
            "analysis_start",
            file=str(path),
            options=self.analysis.options(),
            profile=self.home.selected_profile(),
        )
        self.tabs.setCurrentWidget(self.analysis)
        self.analysis.log.clear()
        self.analysis.result.clear()
        self.home.set_block_reason("")
        self.analysis.stop.setEnabled(True)
        self.analysis_cancel = threading.Event()
        # A new analysis starts a fresh investigation; the old chat belongs
        # to the previous file and misleading answers must not linger.
        self.investigation.chat.clear()
        self.ai_answer_started = False
        self.ai_answer_start = 0
        self.ai_answer_buffer = []
        self.investigation.context_label.setText("Context: no analysis yet")
        self.run_worker(
            service.analyze,
            path,
            on_finished=self.on_analysis_done,
            label=f"Analysing {path.name!r} …",
            show_progress=True,
            cancel=self.analysis_cancel.is_set,
            **self.analysis.options(),
        )

    def stop_analysis(self) -> None:
        """
        Request a cooperative stop of the current analysis.


        """
        self.analysis_cancel.set()
        audit.log_action("analysis_stop_requested")
        self.analysis.log.append("[gui] Stop requested …")
        self.analysis.stop.setEnabled(False)

    def on_analysis_done(self, report) -> None:
        """
        Render a finished analysis.

        Args:
            report (AnalysisReport): The service result.


        """
        self.analysis.stop.setEnabled(False)
        self.last_report = report
        shown = f"Verdict: {report.verdict}\n\n{report.ai}" + (
            "\n\n(cached result)" if report.cached else ""
        )
        self.analysis.result.setHtml(formatting.verdict_html(report.verdict, report.ai))
        audit.log_action("analysis_shown", text=shown, cached=report.cached)
        self.home.set_result(f"Last analysis: {report.verdict}")
        self.report.render(report)
        self.cache_tab.refresh()
        self.analysis.log.append("Analysis complete.")
        self.investigation.context_label.setText(
            f"Context: {Path(report.path).name} — {report.verdict}"
        )
        self.status_message(f"Analysis complete: {Path(report.path).name}")
        self.notify(
            "Analysis complete",
            f"{Path(report.path).name}: {report.verdict}",
        )

    def start_sandbox(self) -> None:
        """
        Confirm the resolved policy, then detonate the Home target.


        """
        target = self.selected_target()
        if target is None:
            return
        path = target.path
        if service.cached_block(path):
            audit.log_action("sandbox_refused_flagged", file=str(path))
            QMessageBox.warning(
                self,
                "CoreBytes",
                "This file was flagged as malicious. CoreBytes will not run it.\n\n"
                "Analyse it again with a fresh cache entry if you believe the "
                "verdict is wrong.",
            )
            self.status_message("Refused: this file was flagged as malicious.")
            return
        selected = self.home.selected_profile()
        try:
            policy = (
                service.policy_by_name(selected)
                if selected
                else service.resolve_auto_policy(path, target.intent)
            )
        except Exception as exc:
            QMessageBox.warning(self, "CoreBytes", f"Invalid policy: {exc}")
            return
        details = "\n".join(f"{key}: {value}" for key, value in policy.__dict__.items())
        audit.log_action(
            "sandbox_prompt",
            file=str(path),
            policy=policy.__dict__,
            profile=selected,
            intent=target.intent,
        )
        dialog = QMessageBox(self)
        dialog.setWindowTitle("Run in sandbox")
        dialog.setText(f"Run this file under the following policy?\n\n{details}")
        dialog.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        dialog.setDefaultButton(QMessageBox.StandardButton.Yes)
        answer = dialog.exec()
        if answer != QMessageBox.StandardButton.Yes:
            audit.log_action("sandbox_cancelled", file=str(path))
            self.status_message("Sandbox run cancelled.")
            return
        audit.log_action("sandbox_accepted", file=str(path))
        self.tabs.setCurrentWidget(self.analysis)
        self.analysis.log.clear()
        self.analysis.result.clear()
        self.home.set_block_reason("")
        self.analysis.stop.setEnabled(False)
        self.investigation.chat.clear()
        self.ai_answer_started = False
        self.ai_answer_start = 0
        self.ai_answer_buffer = []
        self.investigation.context_label.setText(f"Context: {path.name!r} — running")
        self.processes.upsert_run(path.name, "running", "", str(path))
        self.run_worker(
            service.run_sandbox,
            path,
            on_finished=self.on_sandbox_done,
            on_trace=lambda text, name=path.name: self.on_sandbox_trace(name, text),
            on_pid=lambda pid, name=path.name: self.on_sandbox_pid(name, pid),
            label=f"Detonating {path.name!r} …",
            intent=target.intent,
            argv=target.argv,
            profile=selected,
            policy=policy,
        )

    def on_sandbox_trace(self, name: str, text: str) -> None:
        """
        Pick the sample PID out of a live trace line and show it immediately.

        Args:
            name (str): Sample name in the Processes table.
            text (str): One trace line from the sandbox monitor.


        """
        # Trace lines carry the in-sandbox tracer pid, not the host pid the
        # registry needs; the backend reports the real one via on_sandbox_pid.

    def on_sandbox_pid(self, name: str, pid: int) -> None:
        """
        Record a live sample PID in the table and the shared registry.

        Args:
            name (str): Sample name shown in Processes.
            pid (int): The process id reported by the sandbox backend.


        """
        self.processes.set_pid(name, pid)
        service.update_instance_meta(name, pid=pid)

    def on_sandbox_done(self, report) -> None:
        """
        Render a finished sandbox run.

        Args:
            report (AnalysisReport | None): The service result, or None.


        """
        if report is None:
            self.status_message("Sandbox run cancelled.")
            return
        if report.sandbox is None or report.sandbox.backend in ("", "unknown"):
            audit.log_action("sandbox_unavailable", file=report.path)
            QMessageBox.warning(
                self,
                "CoreBytes",
                "The sandbox could not be started for this file on this "
                "system. Check that the platform backend is installed and "
                "that the sample matches the host OS.",
            )
            self.status_message("Sandbox could not be started.")
            return
        self.last_report = report
        process_status = (
            "stopped"
            if report.sandbox and report.sandbox.stopped
            else (
                "timedout"
                if report.sandbox and report.sandbox.timed_out
                else "completed"
            )
        )
        state = "stopped by policy" if process_status == "stopped" else "finished"
        shown = f"Sandbox {state}.\n\nVerdict: {report.verdict}\n\n{report.ai}"
        self.analysis.result.setHtml(
            formatting.verdict_html(report.verdict, f"Sandbox {state}.\n\n{report.ai}")
        )
        audit.log_action(
            "sandbox_shown",
            text=shown,
            status=process_status,
            verdict=report.verdict,
            ai=report.ai,
            cached=report.cached,
            findings=report.findings,
            backend=report.sandbox.backend if report.sandbox else "",
            trace_tail=report.sandbox.trace[-800:] if report.sandbox else "",
        )
        self.analysis.log.append(
            f"Sandbox done: {state} ({report.sandbox.backend if report.sandbox else '?'})"
        )
        reason = ", ".join(report.findings)
        if not reason and process_status == "timedout":
            reason = "the policy timeout was reached"
        self.processes.upsert_run(
            Path(report.path).name,
            process_status,
            reason,
            report.path,
            details=shown,
        )
        self.processes.show_result(report)
        self.home.set_block_reason(reason)
        self.report.render(report)
        self.cache_tab.refresh()
        self.home.set_result(f"Last sandbox: {process_status}")
        self.investigation.context_label.setText(
            f"Context: {Path(report.path).name} — {report.verdict}"
        )
        self.status_message(f"Sandbox run finished: {state}")
        self.notify(
            "Sandbox finished",
            f"{Path(report.path).name}: {process_status} — {report.verdict}",
        )

    def on_refresh_tick(self) -> None:
        """
        Periodic refresh: instances always, policy folders when changed.


        """
        self.refresh_processes(silent=True)
        try:
            signature = service.profile_signature()
        except Exception:
            return
        if signature != self.profile_signature:
            self.profile_signature = signature
            self.refresh_profiles()

    def refresh_processes(self, silent: bool = False) -> None:
        """
        Reload the background instance registry.

        Args:
            silent (bool): Timer-driven refresh, no status or log entries.


        """
        self.run_worker(
            service.list_instances,
            on_finished=lambda result: self.on_processes(result, silent),
            label="Refreshing instances …",
            log_to_output=False,
            silent=silent,
        )

    def on_processes(self, instances: list[dict], silent: bool = False) -> None:
        """
        Fill the Processes table.

        Args:
            instances (list[dict]): Registry entries from the service.


        """
        if not silent:
            audit.log_action(
                "instances_shown",
                count=len(instances),
                statuses=[item.get("status", "") for item in instances],
            )
        table = self.processes.table
        table.setRowCount(len(instances))
        for row, item in enumerate(instances):
            values = (
                item.get("app", ""),
                item.get("status", ""),
                str(item.get("pid", "")),
                str(item.get("reason") or ""),
                str(item.get("file") or ""),
            )
            for column, value in enumerate(values):
                cell = QTableWidgetItem(value)
                if column == 1:
                    cell.setForeground(QColor(formatting.status_color(value)))
                table.setItem(row, column, cell)
        self.processes.apply_filter(self.processes.search.text())

    def selected_instance(self) -> str | None:
        """
        Return the app name of the selected Processes row.

        Returns:
            str | None: The instance name, or None when nothing is selected.

        """
        table = self.processes.table
        rows = [
            index
            for index in table.selectionModel().selectedRows()
            if not table.isRowHidden(index.row())
        ]
        if not rows:
            return None
        item = table.item(rows[0].row(), 0)
        return item.text() if item else None

    def check_process(self) -> None:
        """
        Show the status and log tail of the selected instance.


        """
        name = self.selected_instance()
        if not name:
            return
        audit.log_action("instance_check", app=name)
        self.run_worker(
            service.check_instance,
            name,
            on_finished=lambda text: (
                self.processes.show_detail(str(text)),
                self.status_message(f"Checked {name}."),
            ),
            label=f"Checking {name} …",
        )

    def kill_process(self) -> None:
        """
        Stop the selected instance after confirmation.


        """
        name = self.selected_instance()
        if not name:
            return
        answer = QMessageBox.question(
            self, "Stop instance", f"Stop background instance '{name}'?"
        )
        if answer != QMessageBox.StandardButton.Yes:
            audit.log_action("instance_kill_cancelled", app=name)
            return
        audit.log_action("instance_kill", app=name)
        if service.stop_run(name):
            # Persist the terminal state as well as the table cell; the
            # registry file is what cleanup reads.
            service.update_instance_meta(
                name, status="stopped", reason="stopped by user"
            )
            self.processes.upsert_run(name, "stopped", "stopped by user", name)
            self.status_message(f"Stopped GUI run: {name}.")
            self.refresh_processes()
            return
        self.run_worker(
            service.kill_instance,
            name,
            on_finished=lambda code: (
                self.status_message(f"Stop requested ({code})."),
                self.refresh_processes(),
            ),
            label=f"Stopping {name} …",
        )

    def refresh_profiles(self) -> None:
        """
        Refresh every view of the profiles after a profile edit.


        """
        self.home.populate_profiles()
        self.policy.refresh()
        self.policies.refresh()

    def configure_policy(self) -> None:
        """
        Open the compact policy editor from Home.


        """
        target = self.selected_target()
        app_key = target.key if target else None
        # Pass the resolved path (not just the stem) so the saved policy's
        # .trusted marker binds to the real file's bytes - otherwise a file
        # picked by path but not on PATH (e.g. chrome.exe) cannot be hashed and
        # the policy is clamped back to detonate at run time.
        app_path = target.path if target else None
        audit.log_action("policy_dialog_open", app_key=app_key)
        dialog = tabs.policy_dialog.PolicyDialog(
            self.home, app_name=app_key, app_path=app_path
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            audit.log_action("policy_dialog_cancelled")
            return
        audit.log_action(
            "policy_saved_from_home", app_key=app_key, profile=dialog.saved_name
        )
        self.refresh_profiles()
        if app_key:
            # A companion policy is picked up automatically by (auto); it is
            # not a reusable profile in the Home selector.
            self.home.profile.setCurrentIndex(0)
        else:
            self.home.profile.setCurrentText(dialog.saved_name)
        self.status_message(f"Policy saved: {dialog.saved_name}.")

    def save_app_policy(self) -> None:
        """
        Store a companion policy for the command entered on Home.


        """
        target = self.selected_target()
        if target is None:
            return
        profiles = service.list_profiles()
        names = [profile["name"] for profile in profiles]
        name, ok = QInputDialog.getItem(
            self,
            "Save app policy",
            f"Policy for {target.key}:",
            names,
            0,
            False,
        )
        if not ok or not name:
            return
        audit.log_action("app_policy_request", key=target.key, profile=name)
        try:
            path = service.save_app_policy(target.key, name, app_path=target.path)
        except Exception as exc:
            QMessageBox.warning(self, "CoreBytes", f"Could not save app policy: {exc}")
            return
        self.status_message(f"Saved app policy: {path.name!r}")

    def cleanup_processes(self) -> None:
        """
        Remove finished background instance folders, like --cleanup.


        """
        self.processes.cleanup_button.setEnabled(False)
        self.run_worker(
            service.cleanup_instances,
            on_finished=self.on_cleanup_done,
            label="Cleaning up finished instances …",
            log_to_output=False,
        )

    def on_cleanup_done(self, result: dict) -> None:
        """
        Show the cleanup summary and refresh the table.

        Args:
            result (dict): Removed and failed instance names.


        """
        self.processes.cleanup_button.setEnabled(True)
        removed = result.get("removed", [])
        failed = result.get("failed", [])
        if result.get("busy"):
            self.status_message("Cleanup is already running.")
        elif not removed and not failed:
            self.status_message("Cleanup: nothing to remove.")
        else:
            self.status_message(
                f"Cleanup: {len(removed)} removed, {len(failed)} failed."
            )
        self.refresh_processes()

    def ask_ai(self) -> None:
        """
        Ask the local model about the last analysis facts.


        """
        question = self.investigation.question.text().strip()
        if not question:
            return
        self.investigation.question.clear()
        self.investigation.chat.append(f"<b>You:</b> {html.escape(question)}")
        self.ai_answer_started = False
        self.ai_answer_start = 0
        self.ai_answer_buffer = []
        audit.log_action("ai_question", question=question)
        audit.log_action(
            "ai_render_expected",
            question=question,
            note="full service answer will be logged by ai_investigate_answer",
        )
        self.run_worker(
            service.investigate,
            question,
            self.last_report,
            on_finished=self.on_ai_answer,
            # The non-streaming path is deliberate: with a streaming signal a
            # dropped/completed-early chunk left only the first word on
            # screen. answer_question() returns the whole answer in one go,
            # which on_ai_answer renders as markdown.
            label="Asking the local model …",
        )

    def _chat_insert(self, text: str, rich: bool = False) -> None:
        """
        Insert text at the end of the chat without starting a new line.

        QTextBrowser.append() creates a new block per call, which split a
        streamed answer into one word per line. A text cursor keeps the whole
        answer in one paragraph while still writing incrementally.

        Args:
            text (str): Text or HTML fragment to insert.
            rich (bool): Insert as HTML instead of plain text.


        """
        cursor = self.investigation.chat.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        if rich:
            cursor.insertHtml(text)
        else:
            cursor.insertText(text)
        self.investigation.chat.setTextCursor(cursor)
        self.investigation.chat.ensureCursorVisible()

    def _begin_chat_entry(self, prefix_html: str) -> int:
        """
        Start a new chat answer and return the cursor position of its text.

        A previous markdown answer may end in a list, so force a plain
        paragraph before the prefix to keep the next "You:" line out of it.

        Args:
            prefix_html (str): HTML shown before the answer (speaker label).

        Returns:
            int: Document position where the answer text begins.

        """
        chat = self.investigation.chat
        cursor = chat.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        if cursor.currentList() is not None or cursor.block().length() > 1:
            cursor.insertBlock(QTextBlockFormat())
        chat.setTextCursor(cursor)
        cursor.insertHtml(prefix_html)
        chat.setTextCursor(cursor)
        return cursor.position()

    def on_ai_chunk(self, text: str) -> None:
        """
        Write one streamed answer chunk into the investigation chat.

        Args:
            text (str): A piece of the model answer.


        """
        if not self.ai_answer_started:
            self.ai_answer_start = self._begin_chat_entry("<b>CoreBytes:</b> ")
            self.ai_answer_started = True
        self.ai_answer_buffer.append(str(text))
        self._chat_insert(str(text))

    def on_ai_answer(self, answer: str) -> None:
        """
        Finish the model answer and render it as formatted markdown.

        The streamed plain-text chunks stay visible while the model writes;
        on completion they are replaced by a rich-text fragment so bold,
        bullet lists and headings render properly without touching history.

        Args:
            answer (str): The complete answer from the service.


        """
        if not self.ai_answer_started:
            self.ai_answer_start = self._begin_chat_entry("<b>CoreBytes:</b> ")
        # The service return value can be partial or empty when the model
        # stream raised after a chunk. The buffered chunks are what the user
        # actually saw, so they are authoritative for the final rendering.
        if self.ai_answer_buffer:
            answer = "".join(self.ai_answer_buffer)
        chat = self.investigation.chat
        cursor = chat.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.setPosition(self.ai_answer_start, QTextCursor.MoveMode.KeepAnchor)
        cursor.removeSelectedText()
        cursor.insertFragment(formatting.markdown_fragment(str(answer)))
        chat.setTextCursor(cursor)
        chat.ensureCursorVisible()
        rendered = chat.toPlainText()
        self.ai_answer_started = False
        self.ai_answer_buffer = []
        self.status_message("AI answer ready.")
        audit.log_action(
            "ai_answer_shown",
            text=answer,
            answer_chars=len(str(answer)),
            rendered_chat=rendered,
            rendered_chars=len(rendered),
            markdown_html=formatting.markdown_fragment(str(answer)).toHtml()[:2000],
        )

    def on_theme_changed(self, name: str) -> None:
        """
        Apply a theme immediately when it is picked in Settings.

        Args:
            name (str): system, light or dark.


        """
        theme.apply_theme(QApplication.instance(), name)
        # Report HTML bakes in a label colour; re-render so dark/light and
        # system-light themes never leave stale white-on-white labels.
        self.report.refresh()

    def load_settings(self) -> None:
        """
        Fill the Settings tab from the stored preferences.


        """
        settings = service.load_settings()
        self.analysis.osint.setChecked(bool(settings["use_osint"]))
        self.analysis.dynamic.setChecked(bool(settings["use_dynamic"]))
        self.settings.use_osint.setChecked(bool(settings["use_osint"]))
        self.settings.use_dynamic.setChecked(bool(settings["use_dynamic"]))
        self.settings.start_tray.setChecked(bool(settings["start_in_tray"]))
        self.settings.notify_finished.setChecked(bool(settings["notify_finished"]))
        self.notify_finished = bool(settings["notify_finished"])
        self.settings.model.setText(str(settings["ai_model"]))
        index = self.settings.theme.findText(str(settings["theme"]))
        self.settings.theme.setCurrentIndex(index if index >= 0 else 0)
        # The shared ~/.corebytes tunables and custom monitorings (the GUI view
        # of `corebytes settings`); kept robust so a missing file is harmless.
        self.settings.load_tunables()
        self.settings.refresh_monitors()

    def save_settings(self) -> None:
        """
        Persist GUI preferences and any entered API keys.


        """
        settings = {
            "use_osint": self.settings.use_osint.isChecked(),
            "use_dynamic": self.settings.use_dynamic.isChecked(),
            "start_in_tray": self.settings.start_tray.isChecked(),
            "notify_finished": self.settings.notify_finished.isChecked(),
            "ai_model": self.settings.model.text().strip()
            or GUI_SETTINGS_DEFAULTS["ai_model"],
            "theme": self.settings.theme.currentText()
            or GUI_SETTINGS_DEFAULTS["theme"],
        }
        self.analysis.osint.setChecked(settings["use_osint"])
        self.analysis.dynamic.setChecked(settings["use_dynamic"])
        theme.apply_theme(QApplication.instance(), settings["theme"])
        self.report.refresh()
        audit.log_action(
            "settings_saved",
            settings=settings,
            vt_key_set=bool(self.settings.vt_key.text().strip()),
            ha_key_set=bool(self.settings.ha_key.text().strip()),
        )
        service.save_settings(settings)
        self.notify_finished = settings["notify_finished"]
        env = Env()
        for key, value in (
            ("VIRUSTOTAL_API_KEY", self.settings.vt_key.text().strip()),
            ("HYBRID_ANALYSIS_API_KEY", self.settings.ha_key.text().strip()),
        ):
            if value:
                env.set_env_key(key, value)
        # Persist the shared ~/.corebytes tunables too (same store the CLI
        # writes). A bounded control makes an error unlikely, but surface one.
        tunable_errors = self.settings.save_tunables()
        if tunable_errors:
            self.status_message("Settings saved (some tunables rejected).")
        else:
            self.status_message("Settings saved.")

    def dragEnterEvent(self, event) -> None:
        """
        Accept file drops anywhere in the window.

        Args:
            event: The Qt drag event.


        """
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:
        """
        Forward a dropped file to Home and analyse it.

        Args:
            event: The Qt drop event.


        """
        self.tabs.setCurrentWidget(self.home)
        self.home.dropEvent(event)

    def show_window(self) -> None:
        """
        Restore the window from the tray.


        """
        audit.log_action("window_shown")
        self.show()
        self.activateWindow()
        self.raise_()

    def on_tray_icon_activated(self, reason) -> None:
        """
        Show the window when the tray icon is clicked.

        Args:
            reason: Qt activation reason.


        """
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.show_window()

    def closeEvent(self, event) -> None:
        """
        Close the window to the tray; the tray menu is the real quit.

        Args:
            event: The Qt close event.


        """
        audit.log_action("window_closed_to_tray")
        event.ignore()
        self.hide()
        self.status_message("CoreBytes is still running in the system tray.")


# Local socket name used to ask a running instance to raise its window.
# A second launch must never block on the lock: QLockFile.lock() waits
# indefinitely, parking each extra process until the tray quit releases the
# lock, then replaying every parked launch as a new app.
IPC_NAME = "corebytes-gui-single-instance"


def _notify_running_instance() -> bool:
    """
    Ask the already-running CoreBytes to show its window.

    Returns:
        bool: True when a running instance accepted the request.

    """
    socket = QLocalSocket()
    socket.connectToServer(IPC_NAME)
    if not socket.waitForConnected(500):
        return False
    socket.write(b"show")
    socket.flush()
    socket.waitForBytesWritten(500)
    socket.disconnectFromServer()
    return True


def main_app() -> None:
    """
    Start the Qt event loop with a single-instance lock and crash log.


    """
    crash_path = Path.home() / ".corebytes" / "gui-crash.log"
    lock = QLockFile(str(Path.home() / ".corebytes" / "gui.lock"))
    # A tray-resident app legitimately holds this lock forever. With the
    # default 30s stale time Qt would steal it from a healthy instance.
    lock.setStaleLockTime(0)
    # Windows names a toast after the process/AppUserModelID otherwise, which
    # shows "main.exe" instead of the product name.
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CoreBytes")
        except Exception:
            pass
    app = QApplication(sys.argv)
    app.setApplicationName("CoreBytes")
    app.setApplicationDisplayName("CoreBytes")
    app.setOrganizationName("Slanp")
    app.setFont(QFont(GUI_FONT_FAMILY, GUI_FONT_SIZE))
    app.setQuitOnLastWindowClosed(False)
    server: QLocalServer | None = None
    try:
        crash_path.parent.mkdir(parents=True, exist_ok=True)
        # The local server is the single-instance authority: listening on a
        # name that is already taken fails immediately. QLockFile is kept
        # only as a stale-crash hint, never as a blocking wait.
        server = QLocalServer()
        if not server.listen(IPC_NAME):
            if _notify_running_instance():
                return
            # No responder: a crashed instance left the socket behind.
            QLocalServer.removeServer(IPC_NAME)
            if not server.listen(IPC_NAME):
                return
        if not lock.tryLock(0):
            # Another live process owns the lock file but has no server;
            # treat it as running and exit without waiting.
            server.close()
            _notify_running_instance()
            return

        def on_new_connection() -> None:
            """
            Raise the existing window when another launch asks for it.
            """
            while server.hasPendingConnections():
                connection = server.nextPendingConnection()

                def on_ready(conn=connection) -> None:
                    """
                    Drain the IPC message and raise the running window.
                    """
                    conn.readAll()
                    window.show_window()

                connection.readyRead.connect(on_ready)

        server.newConnection.connect(on_new_connection)
        window = Window()
        theme.apply_theme(app, service.load_settings()["theme"])
        window.show()
        sys.exit(app.exec())
    except SystemExit:
        raise  # Clean quit, not a crash.
    except BaseException:
        crash_path.write_text(traceback.format_exc(), encoding="utf-8")
        audit.log_action("app_exception", crash_log=str(crash_path))
        raise
    finally:
        if server is not None:
            server.close()
        if lock.isLocked():
            lock.unlock()


if __name__ == "__main__":
    main_app()
