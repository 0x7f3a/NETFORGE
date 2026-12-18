"""Security Simulation view: scenario catalogue, attack paths, synthetic events and trace playback."""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFontMetrics
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHeaderView,
    QListWidget,
    QListWidgetItem,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...core.simulation import AttackPath, SCENARIOS, SCENARIO_BY_ID, SimulationEvent, SimulationResult, format_offset
from .. import theme
from ..canvas import TopologyView
from ..widgets import (
    PageHeader,
    StatTile,
    button,
    clear_layout,
    hbox,
    make_label,
    section_label,
    vbox,
)


class ScenarioCard(QFrame):
    clicked = Signal(str)

    def __init__(self, scenario, parent: QWidget | None = None):
        super().__init__(parent)
        self.scenario_id = scenario.id
        self.setObjectName("scenarioCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        sp = self.sizePolicy()
        sp.setHeightForWidth(True)
        self.setSizePolicy(sp)
        lay = vbox((12, 8, 12, 9), 2)
        self.setLayout(lay)
        top = hbox((0, 0, 0, 0), 6)
        top.addWidget(make_label(scenario.name, font=theme.ui_font(13, "demibold")))
        top.addStretch(1)
        lay.addLayout(top)
        lay.addWidget(make_label(scenario.tactic.upper(), font=theme.ui_font(9, "demibold", letter_spacing=1.1), gold=True))
        obj = make_label(scenario.objective, muted=True, wrap=True, font=theme.ui_font(11))
        fm = QFontMetrics(theme.ui_font(11))
        obj_rect = fm.boundingRect(0, 0, 286, 600, int(Qt.TextFlag.TextWordWrap) | int(Qt.AlignmentFlag.AlignLeft), scenario.objective)
        obj.setMinimumHeight(obj_rect.height() + 2)
        lay.addWidget(obj)
        self.setToolTip(scenario.description)

    def hasHeightForWidth(self) -> bool:  # noqa: N802 - Qt API
        return True

    def heightForWidth(self, width: int) -> int:  # noqa: N802 - Qt API
        lay = self.layout()
        if lay is None:
            return super().heightForWidth(width)
        h = lay.heightForWidth(width)
        m = lay.contentsMargins()
        if h < 0:
            h = lay.sizeHint().height()
        return max(h + m.top() + m.bottom(), lay.sizeHint().height())

    def set_selected(self, flag: bool) -> None:
        self.setProperty("selected", bool(flag))
        theme.repolish(self)

    def mousePressEvent(self, event):  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.scenario_id)
        super().mousePressEvent(event)


_EVENT_COLORS = {
    "attempt": theme.TEXT_SOFT,
    "control": theme.INFO,
    "alert": theme.GOLD_BRIGHT,
    "success": theme.WARN,
    "blocked": theme.MUTED,
}


class SimulationView(QWidget):
    def __init__(self, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.controller = controller
        self._cards: dict[str, ScenarioCard] = {}
        self._result: SimulationResult | None = None
        self._selected_path_key: str | None = None
        self._filter_path: str | None = None
        self._events_shown: list[SimulationEvent] = []
        self._syncing = False
        self._trace_timer = QTimer(self)
        self._trace_timer.timeout.connect(self._trace_tick)
        self._trace_rows: list[int] = []
        self._trace_pos = 0

        outer = vbox((0, 0, 0, 0), 0)
        self.setLayout(outer)
        page = QWidget()
        outer.addWidget(page)
        lay = vbox((24, 18, 24, 18), 12)
        page.setLayout(lay)

        lay.addWidget(PageHeader(
            "NETFORGE / SIMULATION", "Security Simulation",
            "Run a predefined, non-destructive scenario against the abstract network model. Scenarios trace reachability "
            "through the topology and produce synthetic events; no traffic is sent to real systems.",
        ))

        body = hbox((0, 0, 0, 0), 14)
        lay.addLayout(body, 1)

        # ---- left column: scenarios + run controls ---------------------------
        left = QWidget()
        left.setFixedWidth(318)
        ll = vbox((0, 0, 0, 0), 6)
        left.setLayout(ll)
        ll.addWidget(section_label("Scenarios"))
        for scenario in SCENARIOS:
            card = ScenarioCard(scenario)
            card.clicked.connect(self._select_scenario)
            self._cards[scenario.id] = card
            ll.addWidget(card)
        ll.addSpacing(4)
        ll.addWidget(section_label("Entry point"))
        self.entry_combo = QComboBox()
        self.entry_combo.setToolTip("Run the scenario from a specific device instead of the scenario default")
        ll.addWidget(self.entry_combo)
        self.run_btn = button("Run scenario", variant="primary", icon="play")
        self.run_btn.clicked.connect(self._run_clicked)
        ll.addWidget(self.run_btn)
        self.status_label = make_label("", muted=True, wrap=True, font=theme.ui_font(11))
        ll.addWidget(self.status_label)
        ll.addStretch(1)
        body.addWidget(left)

        # ---- right column ------------------------------------------------------
        right = vbox((0, 0, 0, 0), 10)
        body.addLayout(right, 1)

        # Details card.
        card = QFrame()
        card.setObjectName("card")
        dl = vbox((16, 12, 16, 12), 6)
        card.setLayout(dl)
        head = hbox((0, 0, 0, 0), 8)
        self.detail_title = make_label("", font=theme.ui_font(17, "demibold"))
        head.addWidget(self.detail_title)
        self.detail_tactic = make_label("", font=theme.ui_font(10, "demibold", letter_spacing=1.3), gold=True)
        head.addWidget(self.detail_tactic)
        head.addStretch(1)
        dl.addLayout(head)
        self.detail_desc = make_label("", muted=True, wrap=True, font=theme.ui_font(12))
        dl.addWidget(self.detail_desc)
        self.detail_objective = make_label("", wrap=True, font=theme.ui_font(11, "medium"))
        self.detail_objective.setStyleSheet(f"color: {theme.GOLD};")
        dl.addWidget(self.detail_objective)
        metrics_row = hbox((0, 0, 0, 0), 8)
        self.sim_tiles: dict[str, StatTile] = {}
        for key, label in [("attempts", "Attempts"), ("reachable", "Reached"), ("blocked", "Blocked"),
                           ("alerts", "Alerts"), ("detection", "Detection")]:
            tile = StatTile(label, "—", "")
            self.sim_tiles[key] = tile
            metrics_row.addWidget(tile, 1)
        dl.addLayout(metrics_row)
        self.note_label = make_label("", wrap=True, font=theme.ui_font(11))
        self.note_label.setStyleSheet(f"color: {theme.GOLD};")
        self.note_label.hide()
        dl.addWidget(self.note_label)
        self.outdated_label = make_label("", wrap=True, font=theme.ui_font(11))
        self.outdated_label.setStyleSheet(f"color: {theme.WARN};")
        self.outdated_label.hide()
        dl.addWidget(self.outdated_label)
        right.addWidget(card)

        # Middle splitter: canvas + paths.
        mid = QSplitter(Qt.Orientation.Horizontal)
        mid.setChildrenCollapsible(False)
        mid.setHandleWidth(1)
        canvas_frame = QFrame()
        canvas_frame.setObjectName("canvasFrame")
        cf = vbox((0, 0, 0, 0), 0)
        canvas_frame.setLayout(cf)
        self.canvas = TopologyView(interactive=False)
        cf.addWidget(self.canvas, 1)
        mid.addWidget(canvas_frame)

        paths_card = QFrame()
        paths_card.setObjectName("card")
        pc = vbox((12, 10, 12, 10), 6)
        paths_card.setLayout(pc)
        ph = hbox((0, 0, 0, 0), 6)
        ph.addWidget(section_label("Attack paths"))
        ph.addStretch(1)
        self.paths_count = make_label("", font=theme.ui_font(10, "regular", mono=True), muted=True)
        ph.addWidget(self.paths_count)
        self.path_filter = QComboBox()
        self.path_filter.addItem("All paths", "all")
        self.path_filter.addItem("Reachable only", "reachable")
        self.path_filter.addItem("Blocked only", "blocked")
        self.path_filter.setFixedWidth(128)
        self.path_filter.currentIndexChanged.connect(lambda *_: self._populate_paths())
        ph.addWidget(self.path_filter)
        pc.addLayout(ph)
        self.paths_list = QListWidget()
        self.paths_list.setWordWrap(True)
        self.paths_list.currentRowChanged.connect(self._on_path_selected)
        pc.addWidget(self.paths_list, 1)
        pb = hbox((0, 0, 0, 0), 6)
        self.trace_btn = button("Trace path", variant="ghost", icon="play", tooltip="Step through the synthetic events of the selected path")
        self.trace_btn.clicked.connect(self._toggle_trace)
        self.trace_btn.setEnabled(False)
        pb.addWidget(self.trace_btn)
        self.show_all_btn = button("All events", variant="ghost", icon="layers", tooltip="Stop filtering events by the selected path")
        self.show_all_btn.clicked.connect(self._show_all_events)
        pb.addWidget(self.show_all_btn)
        pb.addStretch(1)
        pc.addLayout(pb)
        mid.addWidget(paths_card)
        mid.setStretchFactor(0, 5)
        mid.setStretchFactor(1, 4)
        mid.setSizes([520, 420])
        right.addWidget(mid, 1)

        # Events table.
        events_card = QFrame()
        events_card.setObjectName("card")
        el = vbox((12, 10, 12, 10), 6)
        events_card.setLayout(el)
        eh = hbox((0, 0, 0, 0), 8)
        eh.addWidget(section_label("Synthetic events"))
        self.events_title = make_label("", font=theme.ui_font(10, "regular", mono=True), muted=True)
        eh.addWidget(self.events_title)
        eh.addStretch(1)
        el.addLayout(eh)
        self.events_table = QTableWidget(0, 4)
        self.events_table.setHorizontalHeaderLabels(["Time", "Type", "Device", "Message"])
        self.events_table.verticalHeader().setVisible(False)
        self.events_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.events_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.events_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.events_table.setShowGrid(False)
        self.events_table.setAlternatingRowColors(True)
        hdr = self.events_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hdr.setHighlightSections(False)
        self.events_table.setColumnWidth(0, 70)
        self.events_table.setColumnWidth(1, 84)
        self.events_table.setColumnWidth(2, 128)
        self.events_table.verticalHeader().setDefaultSectionSize(24)
        self.events_table.currentCellChanged.connect(self._on_event_selected)
        self.events_table.setFixedHeight(158)
        el.addWidget(self.events_table)
        right.addWidget(events_card)

        self.refresh()

    # ------------------------------------------------------------------ data

    def _scenario(self):
        return SCENARIO_BY_ID.get(self.controller.current_scenario_id or SCENARIOS[0].id, SCENARIOS[0])

    def refresh(self) -> None:
        c = self.controller
        if c.project is None:
            return
        sid = c.current_scenario_id if c.current_scenario_id in SCENARIO_BY_ID else SCENARIOS[0].id
        if c.current_scenario_id != sid:
            c.current_scenario_id = sid
        for key, card in self._cards.items():
            card.set_selected(key == sid)
        scenario = SCENARIO_BY_ID[sid]
        self.detail_title.setText(scenario.name)
        self.detail_tactic.setText(f"{scenario.tactic.upper()}  ·  {scenario.category.upper()}")
        self.detail_desc.setText(scenario.description)
        self.detail_objective.setText("Objective: " + scenario.objective)
        self.detail_objective.setVisible(bool(scenario.objective))

        # Entry combo.
        self.entry_combo.blockSignals(True)
        self.entry_combo.clear()
        self.entry_combo.addItem("Scenario default", "")
        for d in sorted(c.project.devices, key=lambda d: d.name.lower()):
            self.entry_combo.addItem(f"{d.name}  ·  {c.project.zone_name(d.zone)}", d.id)
        override = c.sim_params.get(sid, "")
        idx = self.entry_combo.findData(override)
        self.entry_combo.setCurrentIndex(idx if idx >= 0 else 0)
        self.entry_combo.blockSignals(False)

        result = c.simulations.get(sid)
        if result is None:
            self._result = None
            self._stop_trace()
            self._selected_path_key = None
            self._filter_path = None
            for tile in self.sim_tiles.values():
                tile.set("—", "")
            self.note_label.hide()
            self.outdated_label.hide()
            self.paths_list.blockSignals(True)
            self.paths_list.clear()
            self.paths_list.blockSignals(False)
            self.paths_count.setText("")
            self._populate_events([])
            self.events_title.setText("")
            self.canvas.set_project(c.project, refit=True)
            self.canvas.topo_scene.clear_highlight()
            self.trace_btn.setEnabled(False)
            if c.sim_running:
                self.status_label.setText(f"Running '{scenario.name}' on a snapshot of the topology …")
            else:
                self.status_label.setText("Select a scenario and run it. Results, paths and synthetic events appear here.")
        else:
            self.status_label.setText("")
            self.show_result(result, c.sim_revision.get(sid, c.revision), refit_canvas=True)

    def _select_scenario(self, sid: str) -> None:
        if self.controller.current_scenario_id == sid:
            return
        self._stop_trace()
        self.controller.current_scenario_id = sid
        self._selected_path_key = None
        self._filter_path = None
        self.refresh()

    def _run_clicked(self) -> None:
        sid = self.controller.current_scenario_id or SCENARIOS[0].id
        entry = self.entry_combo.currentData() or ""
        self._stop_trace()
        self.controller.run_simulation(sid, str(entry))

    # ------------------------------------------------------------- rendering

    def show_result(self, result: SimulationResult, revision: int, refit_canvas: bool = True) -> None:
        c = self.controller
        self._result = result
        m = result.metrics()
        self.sim_tiles["attempts"].set(str(m["attempts"]), f"{m['entries']} entry device(s)")
        self.sim_tiles["reachable"].set(str(m["reachable"]), f"{int(m['success_rate'] * 100)}% of attempts")
        self.sim_tiles["blocked"].set(str(m["blocked"]), f"{int(m['block_rate'] * 100)}% of attempts")
        self.sim_tiles["alerts"].set(str(m["alerts"]), "synthetic alert event(s)")
        self.sim_tiles["detection"].set(f"{int(m['detection_rate'] * 100)}%",
                                        f"{m['detected']} of {m['reachable']} reached flows detected")
        self.note_label.setText(result.note)
        self.note_label.setVisible(bool(result.note))
        stale = revision != c.revision
        self.outdated_label.setText("The topology changed after this run. Run the scenario again for current results." if stale else "")
        self.outdated_label.setVisible(stale)
        self.canvas.set_project(c.project, refit=refit_canvas)
        self._selected_path_key = None
        self._filter_path = None
        self._populate_paths(auto_select=True)
        self.trace_btn.setEnabled(bool(result.paths))

    def _filtered_paths(self) -> list[AttackPath]:
        if self._result is None:
            return []
        mode = self.path_filter.currentData() if hasattr(self, "path_filter") else "all"
        paths = list(self._result.paths)
        if mode == "reachable":
            paths = [p for p in paths if p.reachable]
        elif mode == "blocked":
            paths = [p for p in paths if not p.reachable]
        return paths

    def _populate_paths(self, auto_select: bool = False) -> None:
        self._stop_trace()
        result = self._result
        paths = self._filtered_paths()
        self.paths_list.blockSignals(True)
        self.paths_list.clear()
        target_row = -1
        for idx, p in enumerate(paths):
            if p.reachable:
                flags = []
                if p.inspected:
                    flags.append("inspected")
                if p.monitored:
                    flags.append("monitored")
                if p.logged:
                    flags.append("logged")
                text = f"ALLOWED   {p.entry_name} → {p.target_name}\n{p.service_label}/{p.port} ({p.protocol})  ·  risk {p.risk}"
                if flags:
                    text += "  ·  " + " ".join(flags)
            else:
                control = f"{p.blocked_at_name}: {p.blocked_rule or 'default deny'}" if p.blocked_at_name else "no path"
                text = f"BLOCKED   {p.entry_name} → {p.target_name}\n{p.service_label}/{p.port} ({p.protocol})  ·  {control}"
            item = QListWidgetItem(text)
            item.setData(Qt.ItemDataRole.UserRole, p.key)
            item.setToolTip(p.path_text() + ("\n" + p.blocked_reason if not p.reachable and p.blocked_reason else ""))
            item.setForeground(QColor(theme.TEXT_SOFT if p.reachable else theme.MUTED))
            item.setSizeHint(item.sizeHint().expandedTo(item.sizeHint()))
            self.paths_list.addItem(item)
            if p.key == self._selected_path_key:
                target_row = idx
        total = len(result.paths) if result else 0
        self.paths_count.setText(f"{len(paths)} of {total}" if result else "")
        if target_row < 0 and auto_select and paths:
            target_row = 0
        if target_row >= 0:
            self.paths_list.setCurrentRow(target_row)
        self.paths_list.blockSignals(False)
        if target_row >= 0:
            item = self.paths_list.item(target_row)
            self._selected_path_key = str(item.data(Qt.ItemDataRole.UserRole)) if item else None
            path = result.path_by_key(self._selected_path_key) if (result and self._selected_path_key) else None
            self._filter_path = self._selected_path_key
            self._highlight_path(path)
            self._populate_events(self._events_for_path(self._filter_path))
        else:
            self._selected_path_key = None
            self._filter_path = None
            self.canvas.topo_scene.clear_highlight()
            self._populate_events(self._events_for_path(None))

    def _events_for_path(self, key: str | None) -> list[SimulationEvent]:
        if self._result is None:
            return []
        if key is None:
            return list(self._result.events)
        return [e for e in self._result.events if e.flow_key == key]

    def _populate_events(self, events: list[SimulationEvent]) -> None:
        self._syncing = True
        self.events_table.blockSignals(True)
        self.events_table.setRowCount(0)
        self._events_shown = list(events)
        for e in events:
            r = self.events_table.rowCount()
            self.events_table.insertRow(r)
            vals = [format_offset(e.offset), e.type.upper(), e.device_name, e.message]
            color = QColor(_EVENT_COLORS.get(e.type, theme.TEXT_SOFT))
            for c_idx, val in enumerate(vals):
                item = QTableWidgetItem(val)
                item.setForeground(color)
                if c_idx == 0:
                    item.setFont(theme.ui_font(10, "regular", mono=True))
                self.events_table.setItem(r, c_idx, item)
        self.events_table.blockSignals(False)
        self._syncing = False
        if self._filter_path and self._result is not None:
            self.events_title.setText(f"{len(events)} event(s) · filtered to selected path")
            self.show_all_btn.setEnabled(True)
        else:
            self.events_title.setText(f"{len(events)} event(s) · all paths" if self._result is not None else "")
            self.show_all_btn.setEnabled(False)

    def _on_path_selected(self, row: int) -> None:
        if self._syncing:
            return
        self._stop_trace()
        item = self.paths_list.item(row) if row >= 0 else None
        key = str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        self._selected_path_key = key
        self._filter_path = key
        path = self._result.path_by_key(key) if (self._result and key) else None
        self._highlight_path(path)
        self._populate_events(self._events_for_path(self._filter_path))

    def _show_all_events(self) -> None:
        self._stop_trace()
        self._filter_path = None
        self._populate_events(self._events_for_path(None))

    def _highlight_path(self, path: AttackPath | None) -> None:
        scene = self.canvas.topo_scene
        if path is None:
            scene.clear_highlight()
            return
        if path.reachable:
            scene.highlight_path(path.node_ids, path.link_ids, kind="path")
            self.canvas.focus_on(path.node_ids)
        else:
            blocked_at = path.blocked_at
            scene.highlight_path(path.node_ids, path.link_ids, blocked_at=blocked_at, kind="blocked")
            focus = list(path.node_ids) + ([blocked_at] if blocked_at else [])
            self.canvas.focus_on(focus)

    def _on_event_selected(self, row: int, col: int, prev_row: int, prev_col: int) -> None:
        if self._syncing or self._result is None or row < 0 or row >= len(self._events_shown):
            return
        event = self._events_shown[row]
        path = self._result.path_by_key(event.flow_key)
        if path is not None:
            self._highlight_path(path)

    # ------------------------------------------------------------- trace player

    def _toggle_trace(self) -> None:
        if self._trace_timer.isActive():
            self._stop_trace()
            return
        rows = [r for r in range(len(self._events_shown)) if self._events_shown[r].type in ("attempt", "control", "alert", "success", "blocked")]
        if not rows:
            return
        self._trace_rows = rows
        self._trace_pos = 0
        self.trace_btn.setText("Stop trace")
        interval = int(getattr(self.controller, "settings", {}).get("event_step_ms", 900))
        self._trace_timer.start(max(150, interval))
        self._trace_tick()

    def _stop_trace(self) -> None:
        if self._trace_timer.isActive():
            self._trace_timer.stop()
        self.trace_btn.setText("Trace path")

    def _trace_tick(self) -> None:
        if self._trace_pos >= len(self._trace_rows):
            self._stop_trace()
            return
        row = self._trace_rows[self._trace_pos]
        self._trace_pos += 1
        if row < self.events_table.rowCount():
            self._syncing = True
            self.events_table.selectRow(row)
            self.events_table.scrollToItem(self.events_table.item(row, 0))
            self._syncing = False
            event = self._events_shown[row]
            if self._result is not None:
                path = self._result.path_by_key(event.flow_key)
                if path is not None:
                    self._highlight_path(path)
