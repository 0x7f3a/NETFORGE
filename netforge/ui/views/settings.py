"""Settings view: saved projects, sample projects, preferences and about."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QFrame,
    QHeaderView,
    QMessageBox,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ... import __version__
from ...core.analysis import LIMITATIONS
from ...core.samples import SAMPLES
from ...core.storage import StorageError
from .. import theme
from ..widgets import PageHeader, button, clear_layout, hbox, make_label, section_label, vbox


class SettingsView(QWidget):
    def __init__(self, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.controller = controller
        self._loading = False
        self._rows: list[str] = []

        outer = vbox((0, 0, 0, 0), 0)
        self.setLayout(outer)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer.addWidget(scroll)
        page = QWidget()
        scroll.setWidget(page)
        lay = vbox((24, 18, 24, 24), 14)
        page.setLayout(lay)

        lay.addWidget(PageHeader("NETFORGE / SETTINGS", "Settings",
                                 "Saved projects, sample topologies, preferences and application information."))

        # -- saved projects ----------------------------------------------------
        proj_card = QFrame()
        proj_card.setObjectName("card")
        pl = vbox((18, 14, 18, 16), 8)
        proj_card.setLayout(pl)
        head = hbox((0, 0, 0, 0), 8)
        head.addWidget(section_label("Saved projects"))
        head.addStretch(1)
        self.db_label = make_label("", font=theme.ui_font(10, "regular", mono=True), muted=True)
        head.addWidget(self.db_label)
        pl.addLayout(head)
        self.projects_table = QTableWidget(0, 4)
        self.projects_table.setHorizontalHeaderLabels(["Project", "Devices", "Links", "Last saved"])
        self.projects_table.verticalHeader().setVisible(False)
        self.projects_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.projects_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.projects_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.projects_table.setShowGrid(False)
        self.projects_table.setAlternatingRowColors(True)
        hdr = self.projects_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        hdr.setHighlightSections(False)
        self.projects_table.setColumnWidth(1, 84)
        self.projects_table.setColumnWidth(2, 72)
        self.projects_table.setColumnWidth(3, 152)
        self.projects_table.verticalHeader().setDefaultSectionSize(28)
        self.projects_table.setMinimumHeight(120)
        self.projects_table.setMaximumHeight(210)
        self.projects_table.doubleClicked.connect(lambda *_: self._open_selected())
        pl.addWidget(self.projects_table)
        self.projects_msg = make_label("", wrap=True, font=theme.ui_font(11), muted=True)
        pl.addWidget(self.projects_msg)
        brow = hbox((0, 0, 0, 0), 8)
        for text, icon, cb in [
            ("New project", "plus", self._new_project),
            ("Open selected", "folder", self._open_selected),
            ("Delete selected", "trash", self._delete_selected),
            ("Import JSON …", "import", lambda: self.controller.import_project()),
            ("Export current JSON …", "export", lambda: self.controller.export_project()),
        ]:
            b = button(text, variant="ghost", icon=icon)
            b.clicked.connect(cb)
            brow.addWidget(b)
        brow.addStretch(1)
        pl.addLayout(brow)
        lay.addWidget(proj_card)

        # -- samples -------------------------------------------------------------
        sample_card = QFrame()
        sample_card.setObjectName("card")
        sl = vbox((18, 14, 18, 16), 10)
        sample_card.setLayout(sl)
        sl.addWidget(section_label("Sample projects"))
        for sample in SAMPLES:
            row = hbox((0, 0, 0, 0), 12)
            col = vbox((0, 0, 0, 0), 1)
            col.addWidget(make_label(sample["name"], font=theme.ui_font(13, "demibold")))
            col.addWidget(make_label(sample["summary"], muted=True, wrap=True, font=theme.ui_font(11)))
            row.addLayout(col, 1)
            b = button("Load", variant="ghost", icon="import")
            b.clicked.connect(lambda checked=False, sid=sample["id"]: self.controller.load_sample(sid))
            row.addWidget(b, alignment=Qt.AlignmentFlag.AlignVCenter)
            sl.addLayout(row)
        lay.addWidget(sample_card)

        # -- preferences ---------------------------------------------------------
        pref_card = QFrame()
        pref_card.setObjectName("card")
        fl = vbox((18, 14, 18, 16), 10)
        pref_card.setLayout(fl)
        fl.addWidget(section_label("Preferences"))
        self.chk_confirm = QCheckBox("Confirm before deleting a device or link")
        self.chk_confirm.toggled.connect(lambda checked: self._set_setting("confirm_delete", bool(checked)))
        fl.addWidget(self.chk_confirm)
        self.chk_auto = QCheckBox("Run the security analysis automatically after every change")
        self.chk_auto.toggled.connect(lambda checked: self._set_setting("auto_analyze", bool(checked)))
        fl.addWidget(self.chk_auto)
        step_row = hbox((0, 0, 0, 0), 10)
        step_row.addWidget(make_label("Trace playback step delay", font=theme.ui_font(12)))
        self.spin_step = QSpinBox()
        self.spin_step.setRange(150, 3000)
        self.spin_step.setSingleStep(100)
        self.spin_step.setSuffix(" ms")
        self.spin_step.setFixedWidth(110)
        self.spin_step.valueChanged.connect(lambda v: self._set_setting("event_step_ms", int(v)))
        step_row.addWidget(self.spin_step)
        step_row.addWidget(make_label("Time between synthetic events while tracing a path in the Simulation view.", muted=True, font=theme.ui_font(11)))
        step_row.addStretch(1)
        fl.addLayout(step_row)
        lay.addWidget(pref_card)

        # -- about -----------------------------------------------------------------
        about_card = QFrame()
        about_card.setObjectName("card")
        al = vbox((18, 14, 18, 16), 8)
        about_card.setLayout(al)
        al.addWidget(section_label("About NETFORGE"))
        al.addWidget(make_label(f"NETFORGE {__version__} — network security simulation and validation platform.", font=theme.ui_font(13, "demibold")))
        al.addWidget(make_label(
            "NETFORGE models a network topology, evaluates reachability over an abstract packet model, runs predefined "
            "non-destructive scenarios, and derives evidence-backed findings. All simulated activity is abstract: no "
            "traffic is generated and no real host is contacted.",
            muted=True, wrap=True, font=theme.ui_font(12)))
        al.addSpacing(2)
        al.addWidget(section_label("Known limitations of this version"))
        self.limits_box = vbox((0, 0, 0, 0), 4)
        al.addLayout(self.limits_box)
        lay.addWidget(about_card)
        lay.addStretch(1)

    # -- projects ----------------------------------------------------------------

    def refresh(self) -> None:
        c = self.controller
        self.db_label.setText(str(c.store.path))
        current_pid = c.project_id if c.project is not None else None
        selected_pid = self._selected_pid()
        self._loading = True
        table = self.projects_table
        table.blockSignals(True)
        table.setRowCount(0)
        self._rows = []
        try:
            summaries = c.store.list_projects()
        except StorageError as exc:
            summaries = []
            self.projects_msg.setText(f"Could not read the project database: {exc}")
        else:
            self.projects_msg.setText("" if summaries else "No saved projects yet. Save the current project or load a sample.")
        target_row = -1
        for s in summaries:
            r = table.rowCount()
            table.insertRow(r)
            name = s.name + ("   (open)" if s.id == current_pid else "")
            values = [name, str(s.devices), str(s.links), s.updated_at.replace("T", " ")[:19]]
            for cidx, val in enumerate(values):
                item = QTableWidgetItem(val)
                if cidx in (1, 2):
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if cidx == 3:
                    item.setFont(theme.ui_font(10, "regular", mono=True))
                    item.setForeground(theme.qcolor(theme.MUTED))
                table.setItem(r, cidx, item)
            self._rows.append(s.id)
            if s.id == selected_pid:
                target_row = r
        table.blockSignals(False)
        if target_row < 0 and self._rows:
            target_row = 0
        if target_row >= 0:
            table.selectRow(target_row)

        self.chk_confirm.setChecked(bool(c.settings.get("confirm_delete", True)))
        self.chk_auto.setChecked(bool(c.settings.get("auto_analyze", True)))
        self.spin_step.setValue(int(c.settings.get("event_step_ms", 900)))
        self._loading = False

        clear_layout(self.limits_box)
        for line in LIMITATIONS:
            self.limits_box.addWidget(make_label("·  " + line, muted=True, wrap=True, font=theme.ui_font(11)))

    def _selected_pid(self) -> str | None:
        row = self.projects_table.currentRow()
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None

    def _new_project(self) -> None:
        self.controller.new_project()

    def _open_selected(self) -> None:
        pid = self._selected_pid()
        if pid is None:
            QMessageBox.information(self, "No project selected", "Select a saved project in the table first.")
            return
        self.controller.open_project(pid)

    def _delete_selected(self) -> None:
        pid = self._selected_pid()
        if pid is None:
            QMessageBox.information(self, "No project selected", "Select a saved project in the table first.")
            return
        self.controller.delete_saved_project(pid)

    def _set_setting(self, key: str, value) -> None:
        if self._loading:
            return
        self.controller.update_setting(key, value)
