"""Main window: application shell and controller for NETFORGE."""
from __future__ import annotations

import json
import logging
import re
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFrame,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __version__
from ..core.analysis import AnalysisBundle, analyze_project
from ..core.findings import Finding, severity_rank
from ..core.models import Link, Project, new_device, new_id, new_project
from ..core.reporting import build_report
from ..core.samples import SAMPLES, get_sample
from ..core.simulation import SCENARIOS, SCENARIO_BY_ID, SimulationResult, format_offset, run_scenario
from ..core.storage import ProjectStore, StorageError
from . import theme
from .dialogs import ConnectDialog, NewProjectDialog, RequirementsDialog, ZonesVlansDialog
from .glyphs import make_icon
from .views.analysis import AnalysisView
from .views.designer import DesignerView
from .views.findings import FindingsView
from .views.overview import OverviewView
from .views.reports import ReportsView
from .views.settings import SettingsView
from .views.simulation import SimulationView
from .widgets import NAV_ITEMS, NavRail, StatusPill, button, hbox, make_label, vbox
from .workers import FunctionWorker

log = logging.getLogger("netforge.ui")

VIEW_KEYS = [item[0] for item in NAV_ITEMS]


def _slug(text: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", text.strip()).strip("-")
    return s or "project"


def _stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M")


class QtLogHandler(QObject, logging.Handler):
    """Forwards log records from the ``netforge`` logger to the bottom panel."""

    line = Signal(str)

    def __init__(self) -> None:
        QObject.__init__(self)
        logging.Handler.__init__(self)
        self.setLevel(logging.INFO)
        self.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-7s  %(name)s  %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.line.emit(self.format(record))
        except RuntimeError:  # window already destroyed
            pass


class MainWindow(QMainWindow):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle(f"{__app_name__} — Network Security Simulation & Validation")
        self.resize(1500, 950)
        self.setMinimumSize(1140, 740)

        # -- state -----------------------------------------------------------
        self.store: ProjectStore | None = None
        try:
            self.store = ProjectStore()
        except StorageError as exc:  # pragma: no cover - depends on environment
            log.error("Project storage unavailable: %s", exc)
        self.settings: dict = {"confirm_delete": True, "auto_analyze": True, "event_step_ms": 900}

        self.project: Project | None = None
        self.project_id: str = ""
        self.dirty = False
        self.revision = 0

        self.mode = "red"
        self.analysis: AnalysisBundle | None = None
        self.analysis_revision = -1
        self.analysis_stale = True
        self.baseline: AnalysisBundle | None = None
        self.baseline_snapshot: dict | None = None
        self.baseline_name: str = ""
        self.baseline_id: str = ""
        self.baseline_created_at: str = ""
        self._undo_stack: list[tuple[str, dict]] = []
        self._redo_stack: list[tuple[str, dict]] = []
        self._undo_state: str = ""
        self._saved_state: str = ""
        self._undo_last_desc: str = ""
        self._undo_last_time: float = 0.0

        self.simulations: dict[str, SimulationResult] = {}
        self.sim_revision: dict[str, int] = {}
        self.sim_params: dict[str, str] = {}
        self.current_scenario_id: str = SCENARIOS[0].id
        self.sim_running = False

        self.report: dict | None = None
        self.current_view = "overview"

        self._analysis_worker: FunctionWorker | None = None
        self._sim_worker: FunctionWorker | None = None
        self._report_worker: FunctionWorker | None = None
        self._workers: set[FunctionWorker] = set()
        self._analysis_pending = False
        self._sim_pending: tuple[str, str] | None = None

        self._analysis_timer = QTimer(self)
        self._analysis_timer.setSingleShot(True)
        self._analysis_timer.setInterval(500)
        self._analysis_timer.timeout.connect(self._auto_analyze)

        self._load_settings()
        self._build_ui()
        self._install_log_handler()
        self._wire_shortcuts()
        log.info("%s %s ready", __app_name__, __version__)
        self._load_initial_project()

    # ------------------------------------------------------------------ setup

    def _load_settings(self) -> None:
        if self.store is None:
            return
        try:
            self.settings["confirm_delete"] = self.store.get_bool("confirm_delete", True)
            self.settings["auto_analyze"] = self.store.get_bool("auto_analyze", True)
            self.settings["event_step_ms"] = max(150, self.store.get_int("event_step_ms", 900))
        except StorageError as exc:
            log.warning("Could not read settings: %s", exc)

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        root_lay = hbox((0, 0, 0, 0), 0)
        root.setLayout(root_lay)

        self.nav = NavRail()
        root_lay.addWidget(self.nav)

        main = QWidget()
        ml = vbox((0, 0, 0, 0), 0)
        main.setLayout(ml)
        root_lay.addWidget(main, 1)

        # -- top bar -----------------------------------------------------------
        top = QFrame()
        top.setObjectName("topBar")
        top.setFixedHeight(54)
        tl = hbox((16, 0, 14, 0), 8)
        top.setLayout(tl)

        self.project_btn = QToolButton()
        self.project_btn.setObjectName("projectButton")
        self.project_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.project_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.project_btn.setIcon(make_icon("folder", theme.GOLD, 16))
        self.project_btn.setIconSize(QSize(16, 16))
        self.project_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.project_btn.setToolTip("Open, save, import or switch projects")
        self.project_menu = QMenu(self.project_btn)
        self.project_menu.aboutToShow.connect(self._build_project_menu)
        self.project_btn.setMenu(self.project_menu)
        tl.addWidget(self.project_btn)

        self.dirty_label = make_label("UNSAVED", object_name="dirtyLabel", font=theme.ui_font(9, "demibold", letter_spacing=1.3), gold=True)
        self.dirty_label.setToolTip("This project has changes that are not saved to the local database")
        self.dirty_label.hide()
        tl.addWidget(self.dirty_label)
        tl.addStretch(1)

        self.status_pill = StatusPill("IDLE", "idle")
        tl.addWidget(self.status_pill)

        sep = QFrame()
        sep.setObjectName("vsep")
        sep.setFixedSize(1, 24)
        tl.addWidget(sep)

        self.btn_analyze = button("Analyze", variant="ghost", icon="analysis", tooltip="Run the security analysis (F5)")
        self.btn_analyze.clicked.connect(lambda: self.run_analysis(manual=True))
        tl.addWidget(self.btn_analyze)
        self.btn_sim = button("Run scenario", variant="ghost", icon="play", tooltip="Run the selected scenario (F6)")
        self.btn_sim.clicked.connect(self.run_current_scenario)
        tl.addWidget(self.btn_sim)
        self.btn_save = button("Save", variant="primary", icon="save", tooltip="Save the project (Ctrl+S)")
        self.btn_save.clicked.connect(self.save_project)
        tl.addWidget(self.btn_save)
        ml.addWidget(top)

        # -- workspace + bottom panel -------------------------------------------
        self.splitter = QSplitter(Qt.Orientation.Vertical)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setHandleWidth(1)
        ml.addWidget(self.splitter, 1)

        self.stack = QStackedWidget()
        self.splitter.addWidget(self.stack)

        self.views: dict[str, QWidget] = {
            "overview": OverviewView(self),
            "designer": DesignerView(self),
            "analysis": AnalysisView(self),
            "simulation": SimulationView(self),
            "findings": FindingsView(self),
            "reports": ReportsView(self),
            "settings": SettingsView(self),
        }
        for key in VIEW_KEYS:
            self.stack.addWidget(self.views[key])

        self.tabs = QTabWidget()
        self.tabs.setObjectName("bottomTabs")
        self.tabs.setDocumentMode(True)

        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("logView")
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(2500)
        self.log_view.setPlaceholderText("Activity log")
        self.tabs.addTab(self.log_view, "Activity")

        self.events_view = QPlainTextEdit()
        self.events_view.setObjectName("eventsView")
        self.events_view.setReadOnly(True)
        self.events_view.setMaximumBlockCount(2000)
        self.events_view.setPlaceholderText("Synthetic simulation events")
        self.tabs.addTab(self.events_view, "Events")

        self.analysis_out = QPlainTextEdit()
        self.analysis_out.setObjectName("analysisView")
        self.analysis_out.setReadOnly(True)
        self.analysis_out.setMaximumBlockCount(2000)
        self.analysis_out.setPlaceholderText("Analysis output")
        self.tabs.addTab(self.analysis_out, "Analysis output")

        self.tabs.setMinimumHeight(118)
        self.splitter.addWidget(self.tabs)
        self.splitter.setStretchFactor(0, 1)
        self.splitter.setStretchFactor(1, 0)
        self.splitter.setSizes([760, 166])

        self.nav.navigate.connect(self._on_nav)
        self.nav.set_current(0)

    def _install_log_handler(self) -> None:
        lg = logging.getLogger("netforge")
        if lg.level == logging.NOTSET or lg.level > logging.INFO:
            lg.setLevel(logging.INFO)
        self._log_handler = QtLogHandler()
        self._log_handler.line.connect(self._append_log)
        logging.getLogger("netforge").addHandler(self._log_handler)

    def _wire_shortcuts(self) -> None:
        self._shortcuts: list[QShortcut] = []

        def add(key: str, slot) -> None:
            sc = QShortcut(QKeySequence(key), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(slot)
            self._shortcuts.append(sc)

        add("Ctrl+S", self.save_project)
        add("Ctrl+N", self.new_project)
        add("Ctrl+Z", self.undo)
        add("Ctrl+Shift+Z", self.redo)
        add("Ctrl+Y", self.redo)
        add("F5", lambda: self.run_analysis(manual=True))
        add("F6", self.run_current_scenario)
        for i in range(len(VIEW_KEYS)):
            add(f"Ctrl+{i + 1}", lambda k=VIEW_KEYS[i]: self.set_view(k))

    # ------------------------------------------------------------------ log

    def _append_log(self, line: str) -> None:
        self.log_view.appendPlainText(line)

    # ------------------------------------------------------------- view plumbing

    def _on_nav(self, index: int) -> None:
        if 0 <= index < len(VIEW_KEYS):
            self.set_view(VIEW_KEYS[index])

    def set_view(self, key: str) -> None:
        if key not in self.views:
            return
        self.current_view = key
        self.stack.setCurrentWidget(self.views[key])
        idx = VIEW_KEYS.index(key)
        self.nav.set_current(idx)
        self.views[key].refresh()

    def set_mode(self, mode: str) -> None:
        if mode not in ("red", "blue"):
            return
        self.mode = mode
        log.debug("Analysis perspective switched to %s", mode)

    def _update_project_button(self) -> None:
        name = self.project.name if self.project is not None else "No project"
        if len(name) > 44:
            name = name[:41] + "…"
        self.project_btn.setText(f"  {name}")
        if self.project is not None:
            saved = f"saved as {self.project_id}" if self.project_id else "not saved yet"
            self.project_btn.setToolTip(
                f"{self.project.name}\n{len(self.project.devices)} device(s) · {len(self.project.links)} link(s) · {saved}\n"
                "Click to open, save, import or switch projects"
            )
        self.dirty_label.setVisible(bool(self.dirty))

    def _update_status(self) -> None:
        if self.project is None:
            self.status_pill.set_state("idle", "NO PROJECT")
            return
        if self._analysis_worker is not None:
            self.status_pill.set_state("running", "ANALYZING")
        elif self._sim_worker is not None or self.sim_running:
            name = SCENARIO_BY_ID.get(self.current_scenario_id)
            self.status_pill.set_state("running", f"SIMULATING · {name.name.upper()}" if name else "SIMULATING")
        elif self._report_worker is not None:
            self.status_pill.set_state("running", "BUILDING REPORT")
        elif self.analysis is None:
            self.status_pill.set_state("stale", "NOT ANALYZED")
        elif self.analysis_stale:
            self.status_pill.set_state("stale", "ANALYSIS STALE")
        else:
            self.status_pill.set_state("ok", f"ANALYZED · REV {self.analysis_revision}")

    # ------------------------------------------------------------- project menu

    def _build_project_menu(self) -> None:
        menu = self.project_menu
        menu.clear()
        summaries = []
        if self.store is not None:
            try:
                summaries = self.store.list_projects()
            except StorageError as exc:
                log.warning("Could not list projects: %s", exc)
        if summaries:
            for s in summaries[:14]:
                label = f"{s.name}    ·  {s.updated_at.replace('T', ' ')[:16]}"
                act = menu.addAction(label)
                act.setCheckable(True)
                act.setChecked(bool(self.project is not None and s.id == self.project_id))
                act.triggered.connect(lambda checked=False, pid=s.id: self.open_project(pid))
        else:
            act = menu.addAction("No saved projects yet")
            act.setEnabled(False)
        menu.addSeparator()
        act = menu.addAction("New project …")
        act.triggered.connect(lambda *_: self.new_project())
        act = menu.addAction("Save project")
        act.triggered.connect(lambda *_: self.save_project())
        act = menu.addAction("Import JSON …")
        act.triggered.connect(lambda *_: self.import_project())
        act = menu.addAction("Export JSON …")
        act.triggered.connect(lambda *_: self.export_project())
        menu.addSeparator()
        sub = menu.addMenu("Load sample project")
        for sample in SAMPLES:
            act = sub.addAction(sample["name"])
            act.triggered.connect(lambda checked=False, sid=sample["id"]: self.load_sample(sid))

    # -------------------------------------------------------------- project I/O

    def _load_initial_project(self) -> None:
        project: Project | None = None
        pid = ""
        if self.store is not None:
            try:
                pid = self.store.latest_project_id() or ""
                if pid:
                    project = self.store.load_project(pid)
                    if project is None:
                        pid = ""
            except StorageError as exc:
                log.warning("Could not load the last project: %s", exc)
                project, pid = None, ""
        if project is not None:
            self._set_project(project, pid)
            log.info("Opened saved project '%s'", project.name)
            return
        sample = get_sample("branch-flat")
        sample.id = new_id("prj")
        self._set_project(sample, "")
        log.info("Loaded sample project '%s' (%s devices, %s links)", sample.name, len(sample.devices), len(sample.links))

    def _confirm_discard(self) -> bool:
        if self.project is None or not self.dirty:
            return True
        ans = QMessageBox.question(
            self,
            "Unsaved changes",
            f"'{self.project.name}' has unsaved changes.\nDiscard them?",
            QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        return ans == QMessageBox.StandardButton.Discard

    def _set_project(self, project: Project, project_id: str) -> None:
        self._analysis_timer.stop()
        self._analysis_pending = False
        self._sim_pending = None
        self.project = project
        self.project_id = project_id or ""
        self.dirty = False
        self.revision = 0
        self.analysis = None
        self.analysis_revision = -1
        self.analysis_stale = True
        self.baseline = None
        self.baseline_snapshot = None
        self.baseline_name = ""
        self.baseline_id = ""
        self.baseline_created_at = ""
        self._undo_stack.clear()
        self._redo_stack.clear()
        self._undo_last_desc = ""
        self._undo_last_time = 0.0
        self._undo_state = self._project_state()
        self._saved_state = self._undo_state
        self.simulations = {}
        self.sim_revision = {}
        self.sim_params = {}
        self.sim_running = False
        self.report = None
        self.current_scenario_id = SCENARIOS[0].id
        inspector = self.views["designer"].inspector
        inspector.set_project(project)
        self.views["designer"].clear_highlight()
        self._refresh_all(refit=True)
        self._update_project_button()
        self._update_status()
        self._update_undo_ui()
        self.tabs.setCurrentIndex(0)
        self.set_view("overview")
        self.run_analysis()

    def _refresh_all(self, refit: bool = False) -> None:
        inspector = self.views["designer"].inspector
        if self.project is not None:
            inspector.set_project(self.project)
        self.views["designer"].refresh(refit=refit)
        self._refresh_canvas_flags()
        for key in ("overview", "analysis", "simulation", "findings", "reports", "settings"):
            self.views[key].refresh()
        self._refresh_events_tab()

    def _refresh_after_change(self) -> None:
        designer = self.views["designer"]
        designer.refresh(refit=False)
        self._refresh_canvas_flags()
        if self.current_view in ("overview", "analysis", "reports", "findings"):
            self.views[self.current_view].refresh()
        elif self.current_view == "simulation":
            self.views["simulation"].refresh()

    def _refresh_after_analysis(self) -> None:
        for key in ("overview", "analysis", "reports"):
            self.views[key].refresh()
        if self.current_view == "findings":
            self.views["findings"].refresh()
        if self.current_view == "simulation":
            self.views["simulation"].refresh()
        self._refresh_canvas_flags()
        self._refresh_events_tab()

    def new_project(self) -> None:
        if not self._confirm_discard():
            return
        dlg = NewProjectDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        project = new_project(dlg.name(), dlg.description())
        self._set_project(project, "")
        log.info("Created new project '%s'", project.name)

    def save_project(self) -> None:
        if self.project is None:
            return
        if self.store is None:
            QMessageBox.warning(self, "Storage unavailable", "The local project database could not be opened.")
            return
        was_new = not self.project_id
        try:
            self.store.save_project(self.project)
        except StorageError as exc:
            QMessageBox.warning(self, "Could not save project", str(exc))
            log.error("Save failed: %s", exc)
            return
        self.project_id = self.project.id
        self._saved_state = self._project_state()
        self.dirty = False
        self._update_project_button()
        log.info("Saved project '%s' (%s)", self.project.name, "new record" if was_new else "updated")
        if self.current_view == "settings":
            self.views["settings"].refresh()
        elif self.current_view == "analysis":
            self.views["analysis"].refresh()  # saved baseline controls depend on project_id

    def open_project(self, project_id: str) -> None:
        if self.store is None:
            QMessageBox.warning(self, "Storage unavailable", "The local project database could not be opened.")
            return
        if not self._confirm_discard():
            return
        try:
            project = self.store.load_project(project_id)
        except StorageError as exc:
            QMessageBox.warning(self, "Could not open project", str(exc))
            log.error("Open failed: %s", exc)
            return
        if project is None:
            QMessageBox.warning(self, "Project not found", "The selected project no longer exists in the database.")
            self.views["settings"].refresh()
            return
        self._set_project(project, project_id)
        log.info("Opened project '%s'", project.name)

    def load_sample(self, sample_id: str) -> None:
        if not self._confirm_discard():
            return
        try:
            project = get_sample(sample_id)
        except ValueError as exc:
            QMessageBox.warning(self, "Unknown sample", str(exc))
            return
        project.id = new_id("prj")
        self._set_project(project, "")
        log.info("Loaded sample project '%s' (%d devices, %d links)", project.name, len(project.devices), len(project.links))

    def delete_saved_project(self, project_id: str) -> None:
        if self.store is None:
            return
        name = project_id
        try:
            for s in self.store.list_projects():
                if s.id == project_id:
                    name = s.name
                    break
        except StorageError:
            pass
        ans = QMessageBox.question(
            self,
            "Delete saved project",
            f"Delete the saved project '{name}' from the local database?\nThis cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        try:
            deleted = self.store.delete_project(project_id)
        except StorageError as exc:
            QMessageBox.warning(self, "Delete failed", str(exc))
            return
        if deleted:
            log.info("Deleted saved project '%s'", name)
            if project_id == self.project_id:
                self.project_id = ""
                self.baseline_id = ""  # saved baselines were deleted with the project
                log.info("The open project '%s' is no longer saved; use Save to store it again", self.project.name)
        else:
            log.warning("Saved project '%s' was not found", name)
        self._update_project_button()
        self.views["settings"].refresh()

    def export_project(self) -> None:
        if self.project is None:
            return
        if self.store is None:
            QMessageBox.warning(self, "Storage unavailable", "The local project database could not be opened.")
            return
        default = str(Path.home() / f"NETFORGE_{_slug(self.project.name)}_{_stamp()}.json")
        path, _ = QFileDialog.getSaveFileName(self, "Export project as JSON", default, "NETFORGE project (*.json)")
        if not path:
            return
        if not path.lower().endswith(".json"):
            path += ".json"
        try:
            target = self.store.export_json(self.project, path)
        except StorageError as exc:
            QMessageBox.warning(self, "Export failed", str(exc))
            return
        log.info("Exported project '%s' to %s", self.project.name, target)
        QMessageBox.information(self, "Export complete", f"Exported to:\n{target}")

    def import_project(self) -> None:
        if not self._confirm_discard():
            return
        path, _ = QFileDialog.getOpenFileName(self, "Import project JSON", str(Path.home()), "NETFORGE project (*.json)")
        if not path:
            return
        self._import_path(path)

    def open_project_file(self, path: str | Path) -> None:
        if self.store is None:
            return
        if not self._confirm_discard():
            return
        self._import_path(str(path))

    def _import_path(self, path: str) -> bool:
        if self.store is None:
            return False
        try:
            project = self.store.import_json(path)
        except StorageError as exc:
            QMessageBox.warning(self, "Import failed", str(exc))
            log.error("Import failed: %s", exc)
            return False
        project.id = new_id("prj")  # always import as a new record
        try:
            self.store.save_project(project)
        except StorageError as exc:
            QMessageBox.warning(self, "Import failed", f"The project was read but could not be saved: {exc}")
            return False
        self._set_project(project, project.id)
        log.info("Imported project '%s' from %s", project.name, path)
        return True

    # ----------------------------------------------------------- undo / redo

    def _project_state(self) -> str:
        if self.project is None:
            return ""
        data = self.project.to_dict()
        data.pop("updated_at", None)  # volatile: changes on save, not on edits
        return json.dumps(data, sort_keys=True, ensure_ascii=False)

    def _record_undo(self, desc: str) -> None:
        """Push the previous project state before a model change is committed."""
        if self.project is None:
            return
        state = self._project_state()
        if not state or state == self._undo_state:
            return
        now = time.monotonic()
        coalesce = desc == self._undo_last_desc and now - self._undo_last_time < 0.8
        if self._undo_state and not coalesce:
            self._undo_stack.append((desc, json.loads(self._undo_state)))
            if len(self._undo_stack) > 80:
                self._undo_stack.pop(0)
            self._redo_stack.clear()
        self._undo_state = state
        self._undo_last_desc = desc
        self._undo_last_time = now
        self._update_undo_ui()

    def _update_undo_ui(self) -> None:
        views = getattr(self, "views", None)
        if not views or "designer" not in views:
            return
        undo_desc = self._undo_stack[-1][0] if self._undo_stack else ""
        redo_desc = self._redo_stack[-1][0] if self._redo_stack else ""
        views["designer"].update_history(undo_desc, redo_desc)

    def undo(self) -> None:
        if self.project is None or not self._undo_stack:
            return
        desc, prev_state = self._undo_stack.pop()
        self._redo_stack.append((desc, json.loads(self._project_state())))
        self._restore_undo_state(prev_state)
        log.info("Undid: %s", desc)

    def redo(self) -> None:
        if self.project is None or not self._redo_stack:
            return
        desc, next_state = self._redo_stack.pop()
        self._undo_stack.append((desc, json.loads(self._project_state())))
        self._restore_undo_state(next_state)
        log.info("Redid: %s", desc)

    def _restore_undo_state(self, state: dict) -> None:
        project = Project.from_dict(json.loads(json.dumps(state)))
        project.id = self.project.id  # keep the open project identity
        self._analysis_timer.stop()
        self._analysis_pending = False
        self._sim_pending = None
        self.simulations = {}
        self.sim_revision = {}
        self.report = None
        self.project = project
        for sid, entry in list(self.sim_params.items()):
            if entry and project.device(entry) is None:
                self.sim_params[sid] = ""
        self._undo_state = self._project_state()
        self._undo_last_desc = ""
        self._undo_last_time = 0.0
        self.revision += 1
        self.dirty = self._undo_state != self._saved_state
        self.views["designer"].inspector.set_project(project)
        self.views["designer"].clear_highlight()
        self._refresh_all(refit=False)
        self._update_project_button()
        self._refresh_events_tab()
        self._schedule_analysis()
        self._update_undo_ui()

    # -------------------------------------------------------------- model edits

    def on_model_changed(self, desc: str) -> None:
        if self.project is None:
            return
        self._record_undo(desc)
        self.revision += 1
        self.dirty = self._undo_state != self._saved_state
        self._update_project_button()
        log.debug("Model changed: %s (revision %d)", desc, self.revision)
        self._refresh_after_change()
        self._schedule_analysis()

    def _structural_edit(self, desc: str) -> None:
        if self.project is None:
            return
        self.views["designer"].inspector.set_project(self.project)
        log.info(desc)
        self.on_model_changed(desc)

    def add_device(self, kind: str, x: float, y: float) -> None:
        if self.project is None:
            return
        dev = new_device(self.project, kind, float(x), float(y))
        self.project.devices.append(dev)
        log.info("Added %s (%s) at %.0f, %.0f", dev.name, kind, x, y)
        self.on_model_changed(f"Added {dev.name}")
        designer = self.views["designer"]
        designer.canvas.set_mode("select")
        designer.select_device(dev.id)

    def connect_devices(self, a_id: str, b_id: str) -> None:
        project = self.project
        if project is None or a_id == b_id:
            return
        designer = self.views["designer"]
        if any(
            (ln.a_device == a_id and ln.b_device == b_id) or (ln.a_device == b_id and ln.b_device == a_id)
            for ln in project.links
        ):
            log.warning("A link between these devices already exists")
            designer.canvas.set_mode("select")
            return
        a, b = project.device(a_id), project.device(b_id)
        if a is None or b is None:
            return
        dlg = ConnectDialog(project, a_id, b_id, self)
        if dlg.exec() != QDialog.DialogCode.Accepted or not dlg.values:
            return
        v = dlg.values
        project.links.append(
            Link(a_device=a_id, a_iface=v["a_iface"], b_device=b_id, b_iface=v["b_iface"], label=v["label"])
        )
        designer.canvas.set_mode("select")
        log.info("Connected %s (%s) ↔ %s (%s)", a.name, v["a_iface"], b.name, v["b_iface"])
        self.on_model_changed(f"Connected {a.name} and {b.name}")

    def delete_item(self, kind: str, item_id: str) -> None:
        project = self.project
        if project is None:
            return
        designer = self.views["designer"]
        if kind == "device":
            dev = project.device(item_id)
            if dev is None:
                return
            links = [ln for ln in project.links if ln.a_device == item_id or ln.b_device == item_id]
            reqs = [r for r in project.requirements if r.source == item_id or r.destination == item_id]
            if self.settings.get("confirm_delete", True):
                detail = f"{dev.kind.replace('_', ' ')}"
                extra = []
                if links:
                    extra.append(f"{len(links)} link(s)")
                if reqs:
                    extra.append(f"{len(reqs)} requirement(s)")
                suffix = f"\nIts {', '.join(extra)} will be removed as well." if extra else ""
                ans = QMessageBox.question(
                    self,
                    "Delete device",
                    f"Delete {dev.name} ({detail})?{suffix}",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if ans != QMessageBox.StandardButton.Yes:
                    designer.canvas.set_mode("select")
                    return
            project.devices = [d for d in project.devices if d.id != item_id]
            project.links = [ln for ln in project.links if ln.id not in {x.id for x in links}]
            project.requirements = [r for r in project.requirements if r.id not in {x.id for x in reqs}]
            for sid, entry in list(self.sim_params.items()):
                if entry == item_id:
                    self.sim_params[sid] = ""
            desc = f"Deleted device {dev.name}"
            if links:
                desc += f" (+{len(links)} link(s))"
            if reqs:
                desc += f" (+{len(reqs)} requirement(s))"
        elif kind == "link":
            ln = next((x for x in project.links if x.id == item_id), None)
            if ln is None:
                return
            project.links = [x for x in project.links if x.id != item_id]
            desc = f"Deleted link {ln.label or ln.id}"
        else:
            return
        designer.canvas.set_mode("select")
        designer.clear_highlight()
        designer.inspector.set_project(project)
        log.info(desc)
        self.on_model_changed(desc)

    def move_device(self, device_id: str, x: float, y: float) -> None:
        if self.project is None:
            return
        dev = self.project.device(device_id)
        if dev is None:
            return
        if abs(dev.x - x) < 0.01 and abs(dev.y - y) < 0.01:
            return
        dev.x, dev.y = x, y
        self.on_model_changed(f"Moved {dev.name}")

    def edit_zones_vlans(self) -> None:
        if self.project is None:
            return
        dlg = ZonesVlansDialog(self.project, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            log.info("Zones and VLANs updated (%d zone(s), %d VLAN record(s))", len(self.project.zones), len(self.project.vlans))
            self._structural_edit("Zones and VLANs edited")

    def edit_requirements(self) -> None:
        if self.project is None:
            return
        dlg = RequirementsDialog(self.project, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            log.info("Connectivity requirements updated (%d requirement(s))", len(self.project.requirements))
            self._structural_edit("Connectivity requirements edited")

    def locate_devices(self, device_ids: list[str], title: str = "") -> None:
        if self.project is None:
            return
        ids = [d for d in device_ids if self.project.device(d) is not None]
        if not ids:
            log.info("No modelled device to locate for this finding")
            return
        self.set_view("designer")
        self.views["designer"].highlight_path(ids, [], kind="focus")
        log.debug("Located %d device(s)%s", len(ids), f" for '{title}'" if title else "")

    def open_finding(self, finding_id: str) -> None:
        self.set_view("findings")
        self.views["findings"].select_finding(finding_id)

    def set_baseline(self) -> None:
        if self.analysis is None or self.project is None:
            log.warning("No analysis available to use as a baseline")
            return
        if self.analysis_stale or self.analysis_revision != self.revision:
            log.warning("The analysis is out of date; run the analysis before capturing a baseline")
            QMessageBox.information(
                self, "Set baseline",
                "The analysis is out of date. Run the analysis (F5), then set the baseline.",
            )
            return
        self.baseline = self.analysis
        self.baseline_snapshot = json.loads(self._project_state())
        self.baseline_name = "Captured baseline"
        self.baseline_id = ""
        self.baseline_created_at = self.analysis.generated_at
        log.info("Baseline captured at revision %d (posture red %d, blue %d)",
                 self.baseline.revision, *[self.baseline.posture_for(m)[0] for m in ("red", "blue")])
        if self.current_view == "analysis":
            self.views["analysis"].refresh()

    def clear_baseline(self) -> None:
        if self.baseline is None:
            return
        self.baseline = None
        self.baseline_snapshot = None
        self.baseline_name = ""
        self.baseline_id = ""
        self.baseline_created_at = ""
        self.sim_params.pop("__report__", None)
        log.info("Baseline cleared")
        if self.current_view == "analysis":
            self.views["analysis"].refresh()

    def save_baseline(self, name: str) -> bool:
        """Store the captured baseline under a name in the local database."""
        clean = name.strip()
        if self.baseline is None or self.baseline_snapshot is None:
            log.warning("Capture a baseline before saving it under a name")
            return False
        if not clean:
            return False
        if self.store is None:
            QMessageBox.warning(self, "Storage unavailable", "The local project database could not be opened.")
            return False
        if not self.project_id:
            QMessageBox.information(
                self, "Save baseline",
                "Save the project first. Named baselines are stored with the saved project.",
            )
            return False
        try:
            summary = self.store.save_baseline(self.project_id, clean, self.baseline_snapshot)
        except StorageError as exc:
            QMessageBox.warning(self, "Could not save baseline", str(exc))
            log.error("Could not save baseline: %s", exc)
            return False
        self.baseline_name = summary.name
        self.baseline_id = summary.id
        log.info("Saved baseline '%s' (%s)", summary.name, summary.id)
        if self.current_view == "analysis":
            self.views["analysis"].refresh()
        return True

    def load_saved_baseline(self, baseline_id: str) -> bool:
        """Load a stored baseline and use it for what-if comparisons."""
        if self.store is None or not baseline_id:
            return False
        try:
            loaded = self.store.load_baseline(baseline_id)
        except StorageError as exc:
            QMessageBox.warning(self, "Could not load baseline", str(exc))
            log.error("Could not load baseline: %s", exc)
            return False
        if loaded is None:
            log.warning("Saved baseline %s no longer exists", baseline_id)
            if self.current_view == "analysis":
                self.views["analysis"].refresh()
            return False
        summary, data = loaded
        try:
            bundle = analyze_project(Project.from_dict(data), revision=0)
        except Exception as exc:  # noqa: BLE001 - keep the UI alive
            QMessageBox.warning(self, "Could not load baseline", f"The stored baseline is damaged: {exc}")
            log.error("Could not analyse baseline %s: %s", baseline_id, exc)
            return False
        self.baseline = bundle
        self.baseline_snapshot = data
        self.baseline_name = summary.name
        self.baseline_id = summary.id
        self.baseline_created_at = summary.created_at
        log.info("Loaded baseline '%s' (posture red %d, blue %d)",
                 summary.name, *[bundle.posture_for(m)[0] for m in ("red", "blue")])
        if self.current_view == "analysis":
            self.views["analysis"].refresh()
        return True

    def delete_saved_baseline(self, baseline_id: str) -> bool:
        if self.store is None or not baseline_id:
            return False
        try:
            deleted = self.store.delete_baseline(baseline_id)
        except StorageError as exc:
            QMessageBox.warning(self, "Delete failed", str(exc))
            return False
        if self.baseline_id == baseline_id:
            self.baseline_id = ""
            self.baseline_name = "Captured baseline" if self.baseline is not None else ""
        log.info("Deleted saved baseline" if deleted else "Saved baseline was not found")
        if self.current_view == "analysis":
            self.views["analysis"].refresh()
        return deleted

    def update_setting(self, key: str, value) -> None:
        self.settings[key] = value
        if self.store is not None:
            try:
                if isinstance(value, bool):
                    self.store.set_bool(key, value)
                elif isinstance(value, int):
                    self.store.set_int(key, value)
            except StorageError as exc:
                log.warning("Could not persist setting %s: %s", key, exc)
                return
        log.info("Setting %s = %s", key, value)

    # ---------------------------------------------------------------- analysis

    def _schedule_analysis(self) -> None:
        if self.project is None:
            return
        self.analysis_stale = self.analysis is None or self.analysis_revision != self.revision
        self._update_status()
        if self.settings.get("auto_analyze", True):
            self._analysis_timer.start()
        else:
            for key in ("overview", "analysis"):
                if key == self.current_view or key == "analysis":
                    self.views[key].refresh()

    def _auto_analyze(self) -> None:
        if self.project is None:
            return
        if self.analysis is None or self.analysis_revision != self.revision:
            self.run_analysis()

    def run_analysis(self, manual: bool = False) -> None:
        if self.project is None:
            return
        if self._analysis_worker is not None:
            self._analysis_pending = True
            return
        try:
            snapshot = Project.from_dict(self.project.to_dict())
        except Exception as exc:  # noqa: BLE001 - keep the UI alive
            log.exception("Could not snapshot the project for analysis: %s", exc)
            return
        rev = self.revision
        self._analysis_timer.stop()
        self._analysis_pending = False
        worker = FunctionWorker(analyze_project, snapshot, revision=rev, max_pairs=120)
        worker.succeeded.connect(lambda bundle, r=rev: self._on_analysis_ready(bundle, r))
        worker.failed.connect(self._on_analysis_failed)
        worker.finished.connect(lambda w=worker: self._worker_finished(w, "_analysis_worker"))
        self._spawn(worker, "_analysis_worker")
        self._update_status()
        if manual:
            log.debug("Analysis requested manually (revision %d)", rev)

    def _on_analysis_ready(self, bundle: AnalysisBundle, rev: int) -> None:
        self.analysis = bundle
        self.analysis_revision = rev
        self.analysis_stale = rev != self.revision
        rs, rg = bundle.posture_for("red")
        bs, bg = bundle.posture_for("blue")
        log.info(
            "Analysis complete (revision %d): %d finding(s) · posture Red %d (%s) · Blue %d (%s)",
            rev, len(bundle.findings), rs, rg, bs, bg,
        )
        self._write_analysis_output(bundle)
        self._refresh_after_analysis()
        self._update_status()
        if self._analysis_pending:
            self._analysis_pending = False
            if self.analysis_stale:
                QTimer.singleShot(0, self.run_analysis)

    def _on_analysis_failed(self, message: str) -> None:
        log.error("Analysis failed: %s", message)
        self.analysis_out.setPlainText(f"ANALYSIS FAILED\n{message}")
        self.tabs.setCurrentWidget(self.analysis_out)
        self._update_status()

    def _write_analysis_output(self, bundle: AnalysisBundle) -> None:
        lines: list[str] = []

        def add(text: str = "") -> None:
            lines.append(text)

        rs, rg = bundle.posture_for("red")
        bs, bg = bundle.posture_for("blue")
        add(f"ANALYSIS  ·  '{bundle.project_name}'  ·  revision {bundle.revision}  ·  {bundle.generated_at.replace('T', ' ')}")
        add(f"Posture       Red Team {rs}/100 (grade {rg})    Blue Team {bs}/100 (grade {bg})")
        for mode, label in (("red", "Red Team"), ("blue", "Blue Team")):
            items = bundle.findings_for(mode)
            counts: dict[str, int] = {}
            for f in items:
                counts[f.severity] = counts.get(f.severity, 0) + 1
            dist = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if counts.get(s))
            add(f"Findings      {label}: {len(items)} ({dist or 'none'})")
        add("")
        add("Analysis scenarios")
        for sc in bundle.scenario_summaries:
            add(f"  {sc['name']:<26} attempts {sc['attempts']:>3} · reached {sc['reachable']:>3} · blocked {sc['blocked']:>3} · alerts {sc['alerts']:>3}")
        add("")
        reqs = bundle.requirements
        ok = sum(1 for r in reqs if r["satisfied"])
        add(f"Connectivity requirements   {ok} of {len(reqs)} satisfied")
        for r in reqs[:12]:
            mark = "OK  " if r["satisfied"] else "FAIL"
            line = f"  [{mark}] {r['name']}: {r['source_name']} → {r['destination_name']} ({r['service_label']})"
            if not r["satisfied"]:
                line += f" — {r['detail']}"
            add(line)
        if len(reqs) > 12:
            add(f"  … {len(reqs) - 12} more requirement(s)")
        add("")
        add("Control validation")
        for rec in bundle.control_validation[:12]:
            state = "logging on" if rec["logging"] else "no logging"
            add(f"  {rec['device_name']:<16} {rec['kind']:<7} {rec['control']:<28} allowed {rec['allowed']:>3} · blocked {rec['blocked']:>3} · {state}")
        if len(bundle.control_validation) > 12:
            add(f"  … {len(bundle.control_validation) - 12} more control record(s)")
        add("")
        add("Posture factors (Red Team)")
        for line in bundle.posture_breakdown("red")[:10]:
            add(f"  · {line}")
        add("Posture factors (Blue Team)")
        for line in bundle.posture_breakdown("blue")[:10]:
            add(f"  · {line}")
        self.analysis_out.setPlainText("\n".join(lines))

    def _refresh_canvas_flags(self) -> None:
        scene = self.views["designer"].canvas.topo_scene
        scene.clear_flags()
        if self.analysis is None:
            return
        worst: dict[str, tuple[int, str]] = {}
        for f in self.analysis.findings:
            r = severity_rank(f.severity)
            for did in f.affected_devices:
                if did not in worst or r < worst[did][0]:
                    worst[did] = (r, f.severity)
        for did, (_, sev) in worst.items():
            scene.set_device_flag(did, theme.severity_color(sev))

    # --------------------------------------------------------------- simulation

    def run_current_scenario(self) -> None:
        if self.project is None:
            return
        sid = self.current_scenario_id if self.current_scenario_id in SCENARIO_BY_ID else SCENARIOS[0].id
        entry = self.sim_params.get(sid, "")
        if entry and self.project.device(entry) is None:
            entry = ""
        if self.current_view != "simulation":
            self.set_view("simulation")
        self.run_simulation(sid, entry)

    def run_simulation(self, scenario_id: str, entry_override: str = "") -> None:
        if self.project is None:
            return
        if scenario_id not in SCENARIO_BY_ID:
            log.warning("Unknown scenario '%s'", scenario_id)
            return
        if self._sim_worker is not None:
            self._sim_pending = (scenario_id, entry_override)
            log.info("A simulation is already running; '%s' is queued next", SCENARIO_BY_ID[scenario_id].name)
            return
        try:
            snapshot = Project.from_dict(self.project.to_dict())
        except Exception as exc:  # noqa: BLE001
            log.exception("Could not snapshot the project for simulation: %s", exc)
            return
        rev = self.revision
        self.sim_params[scenario_id] = entry_override
        self.sim_running = True
        self._sim_pending = None
        log.info("Running scenario '%s' (revision %d)", SCENARIO_BY_ID[scenario_id].name, rev)
        worker = FunctionWorker(run_scenario, snapshot, scenario_id, entry_override=entry_override, max_pairs=120)
        worker.succeeded.connect(lambda result, s=scenario_id, r=rev: self._on_sim_ready(result, s, r))
        worker.failed.connect(self._on_sim_failed)
        worker.finished.connect(lambda w=worker: self._worker_finished(w, "_sim_worker"))
        self._spawn(worker, "_sim_worker")
        self._update_status()
        if self.current_view == "simulation":
            self.views["simulation"].refresh()

    def _on_sim_ready(self, result: SimulationResult, scenario_id: str, rev: int) -> None:
        self.sim_running = False
        self.simulations[scenario_id] = result
        self.sim_revision[scenario_id] = rev
        m = result.metrics()
        log.info(
            "Scenario '%s' finished: %d attempt(s), %d reached, %d blocked, %d alert(s) (revision %d)",
            result.scenario_name, m["attempts"], m["reachable"], m["blocked"], m["alerts"], rev,
        )
        self._refresh_events_tab()
        if self.current_view == "simulation":
            self.views["simulation"].refresh()
        elif self.current_view == "overview":
            self.views["overview"].refresh()
        self._update_status()
        if self._sim_pending:
            sid, entry = self._sim_pending
            self._sim_pending = None
            QTimer.singleShot(0, lambda: self.run_simulation(sid, entry))

    def _on_sim_failed(self, message: str) -> None:
        self.sim_running = False
        log.error("Simulation failed: %s", message)
        self._update_status()
        sv = self.views["simulation"]
        sv.refresh()
        sv.status_label.setText(f"Simulation failed: {message}")
        if self._sim_pending:
            sid, entry = self._sim_pending
            self._sim_pending = None
            QTimer.singleShot(0, lambda: self.run_simulation(sid, entry))

    def _refresh_events_tab(self) -> None:
        view = self.events_view
        view.clear()
        if self.simulations:
            latest = max(self.simulations.values(), key=lambda r: r.ran_at)
            view.appendPlainText(
                f"SCENARIO  {latest.scenario_name}  ·  ran {latest.ran_at.replace('T', ' ')}  ·  {len(latest.events)} synthetic event(s)"
            )
            for e in latest.events:
                view.appendPlainText(f"{format_offset(e.offset)}  {e.type.upper():<9} {e.device_name:<18} {e.message}")
            rev = self.sim_revision.get(latest.scenario_id, self.revision)
            if rev != self.revision:
                view.appendPlainText("(The topology changed after this scenario was run.)")
        elif self.analysis is not None:
            view.appendPlainText(
                f"ANALYSIS SCENARIOS  ·  {self.analysis.generated_at.replace('T', ' ')}  ·  5 scenarios  ·  synthetic events"
            )
            for sid, events in self.analysis.scenario_events.items():
                sc = SCENARIO_BY_ID.get(sid)
                view.appendPlainText(f"── {sc.name if sc else sid} ({len(events)} event(s)) ──")
                for ev in events[:70]:
                    view.appendPlainText(
                        f"{format_offset(int(ev.get('offset', 0)))}  {str(ev.get('type', '')).upper():<9} "
                        f"{str(ev.get('device_name', '')):<18} {ev.get('message', '')}"
                    )
                if len(events) > 70:
                    view.appendPlainText(f"   … {len(events) - 70} more event(s)")
        else:
            view.appendPlainText("No synthetic events yet. Run an analysis or a scenario.")

    # ------------------------------------------------------------------ reports

    def generate_report(self, scope: str = "combined") -> None:
        if self.project is None:
            return
        if self._report_worker is not None:
            return
        if scope not in ("combined", "red", "blue"):
            scope = "combined"
        try:
            snapshot = Project.from_dict(self.project.to_dict())
        except Exception as exc:  # noqa: BLE001
            log.exception("Could not snapshot the project for the report: %s", exc)
            return
        rev = self.revision
        fresh = self.analysis if (self.analysis is not None and self.analysis_revision == rev) else None

        def task():
            bundle = fresh if fresh is not None else analyze_project(snapshot, revision=rev, max_pairs=120)
            report = build_report(snapshot, bundle, scope)
            return report, bundle, rev, fresh is None

        self.views["reports"].generate_btn.setEnabled(False)
        self.views["reports"].status_label.setText("Running a fresh analysis and building the report …")
        worker = FunctionWorker(task)
        worker.succeeded.connect(self._on_report_ready)
        worker.failed.connect(self._on_report_failed)
        worker.finished.connect(lambda w=worker: self._worker_finished(w, "_report_worker"))
        self._spawn(worker, "_report_worker")
        self._update_status()

    def _on_report_ready(self, payload) -> None:
        report, bundle, rev, ran_fresh = payload
        self.views["reports"].generate_btn.setEnabled(True)
        self.report = report
        if ran_fresh and rev == self.revision:
            self.analysis = bundle
            self.analysis_revision = rev
            self.analysis_stale = False
            self._write_analysis_output(bundle)
            self._refresh_after_analysis()
        elif ran_fresh:
            self.analysis_stale = True
            self._schedule_analysis()
        meta = report["report"]
        log.info("Report generated: scope %s, %d finding(s), %d simulation result(s)",
                 meta["scope_label"], len(report["findings"]), len(report["simulations"]))
        rv = self.views["reports"]
        rv.refresh()
        rv.show_report(report)
        self._update_status()

    def _on_report_failed(self, message: str) -> None:
        log.error("Report generation failed: %s", message)
        rv = self.views["reports"]
        rv.generate_btn.setEnabled(True)
        rv.status_label.setText(f"Report failed: {message}")
        self._update_status()
        QMessageBox.warning(self, "Report failed", message)

    # ------------------------------------------------------------------ workers

    def _spawn(self, worker: FunctionWorker, attr: str) -> None:
        setattr(self, attr, worker)
        self._workers.add(worker)
        worker.start()

    def _worker_finished(self, worker: FunctionWorker, attr: str) -> None:
        if getattr(self, attr) is worker:
            setattr(self, attr, None)
        self._workers.discard(worker)
        worker.deleteLater()
        if attr == "_sim_worker" and not self.sim_running and getattr(self, "_sim_worker", None) is None:
            self.sim_running = False
        self._update_status()

    # -------------------------------------------------------------------- close

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._analysis_timer.stop()
        for w in list(self._workers):
            try:
                w.wait(2500)
            except RuntimeError:
                pass
        logging.getLogger("netforge").removeHandler(self._log_handler)
        super().closeEvent(event)
