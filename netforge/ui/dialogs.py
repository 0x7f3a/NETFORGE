"""Modal dialogs for NETFORGE."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..core.models import (
    ANY_SERVICE,
    SERVICE_CATALOG,
    Device,
    Interface,
    Project,
    Requirement,
    SERVICE_CATALOG as CATALOG,
    VLAN,
    Zone,
    new_id,
    parse_network,
    zone_color_for_trust,
)
from . import theme
from .widgets import button, hbox, make_label, mono_label, section_label, vbox


def _dialog_layout(dialog: QDialog, margins=(20, 18, 20, 16), spacing=10) -> QVBoxLayout:
    lay = vbox(margins, spacing)
    dialog.setLayout(lay)
    return lay


def _table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    t.horizontalHeader().setHighlightSections(False)
    t.setAlternatingRowColors(True)
    return t


def _error_label() -> QLabel:
    lbl = make_label("", font=theme.ui_font(11), wrap=True)
    lbl.setStyleSheet(f"color: {theme.DANGER};")
    lbl.hide()
    return lbl


def _show_error(label: QLabel, message: str) -> None:
    label.setText(message)
    label.setVisible(bool(message))


# ---------------------------------------------------------------------------
# New project
# ---------------------------------------------------------------------------


class NewProjectDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("New project")
        self.setMinimumWidth(430)
        lay = _dialog_layout(self)
        lay.addWidget(make_label("NEW PROJECT", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        lay.addWidget(make_label("Start an empty network", font=theme.ui_font(17, "demibold")))
        lay.addWidget(make_label("The project starts with four zones: Untrusted, DMZ, Internal and Management.",
                                 muted=True, wrap=True, font=theme.ui_font(12)))
        lay.addWidget(section_label("Name"))
        self.name_edit = QLineEdit("Untitled Network")
        lay.addWidget(self.name_edit)
        lay.addWidget(section_label("Description"))
        self.desc_edit = QPlainTextEdit()
        self.desc_edit.setFixedHeight(70)
        self.desc_edit.setPlaceholderText("Purpose, scope, environment ...")
        lay.addWidget(self.desc_edit)
        self.error = _error_label()
        lay.addWidget(self.error)
        row = hbox((0, 6, 0, 0), 8)
        row.addStretch(1)
        cancel = button("Cancel", variant="ghost")
        cancel.clicked.connect(self.reject)
        create = button("Create project", variant="primary", icon="check")
        create.clicked.connect(self._on_accept)
        row.addWidget(cancel)
        row.addWidget(create)
        lay.addLayout(row)

    def _on_accept(self) -> None:
        if not self.name_edit.text().strip():
            _show_error(self.error, "Project name must not be empty.")
            return
        self.accept()

    @property
    def name(self) -> str:
        return self.name_edit.text().strip()

    @property
    def description(self) -> str:
        return self.desc_edit.toPlainText().strip()


# ---------------------------------------------------------------------------
# Connect two devices
# ---------------------------------------------------------------------------


class ConnectDialog(QDialog):
    """Choose the interfaces for a new link between two devices."""

    def __init__(self, project: Project, a_id: str, b_id: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.project = project
        self.a = project.device(a_id)
        self.b = project.device(b_id)
        if self.a is None or self.b is None:
            raise ValueError("Both devices must exist before creating a link.")
        self.setWindowTitle("Create link")
        self.setMinimumWidth(480)
        self.values: dict[str, str] | None = None

        lay = _dialog_layout(self)
        lay.addWidget(make_label("NEW LINK", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        lay.addWidget(make_label(f"{self.a.name}  ↔  {self.b.name}", font=theme.ui_font(17, "demibold")))
        lay.addWidget(make_label("Pick one free interface on each device. Interfaces are configured in the inspector.",
                                 muted=True, wrap=True, font=theme.ui_font(12)))

        self.a_combo = QComboBox()
        self.b_combo = QComboBox()
        free_a = self._free_interfaces(self.a)
        free_b = self._free_interfaces(self.b)
        for iface in free_a:
            self.a_combo.addItem(self._iface_text(self.a, iface), iface.name)
        for iface in free_b:
            self.b_combo.addItem(self._iface_text(self.b, iface), iface.name)

        row = hbox((0, 4, 0, 0), 10)
        col_a = vbox((0, 0, 0, 0), 4)
        col_a.addWidget(section_label(f"{self.a.name} interface"))
        col_a.addWidget(self.a_combo)
        col_b = vbox((0, 0, 0, 0), 4)
        col_b.addWidget(section_label(f"{self.b.name} interface"))
        col_b.addWidget(self.b_combo)
        row.addLayout(col_a, 1)
        row.addLayout(col_b, 1)
        lay.addLayout(row)

        lay.addWidget(section_label("Link label (optional)"))
        self.label_edit = QLineEdit()
        self.label_edit.setPlaceholderText("e.g. Uplink, Transit, SPAN ...")
        lay.addWidget(self.label_edit)

        self.error = _error_label()
        lay.addWidget(self.error)

        hints = []
        if not free_a:
            hints.append(f"{self.a.name} has no free interface. Add one in the inspector first.")
        if not free_b:
            hints.append(f"{self.b.name} has no free interface. Add one in the inspector first.")
        if hints:
            _show_error(self.error, " ".join(hints))

        btn_row = hbox((0, 6, 0, 0), 8)
        btn_row.addStretch(1)
        cancel = button("Cancel", variant="ghost")
        cancel.clicked.connect(self.reject)
        create = button("Create link", variant="primary", icon="link")
        create.clicked.connect(self._on_accept)
        create.setEnabled(bool(free_a and free_b))
        btn_row.addWidget(cancel)
        btn_row.addWidget(create)
        lay.addLayout(btn_row)

    @staticmethod
    def _free_interfaces(dev: Device) -> list[Interface]:
        return [i for i in dev.interfaces if i.enabled]

    def _iface_text(self, dev: Device, iface: Interface) -> str:
        used = self.project.links_on_iface(dev.id, iface.name)
        if iface.mode == "routed":
            desc = iface.cidr() or "no IP"
        elif iface.mode == "access":
            desc = f"access VLAN {iface.vlan}"
        else:
            desc = "trunk " + ", ".join(str(v) for v in iface.trunk_vlans)
        suffix = "  (connected)" if used else ""
        return f"{iface.name} — {desc}{suffix}"

    def _on_accept(self) -> None:
        a_if = self.a_combo.currentData()
        b_if = self.b_combo.currentData()
        if not a_if or not b_if:
            _show_error(self.error, "Select an interface on both devices.")
            return
        if self.project.links_on_iface(self.a.id, str(a_if)):
            _show_error(self.error, f"Interface {a_if} on {self.a.name} is already connected.")
            return
        if self.project.links_on_iface(self.b.id, str(b_if)):
            _show_error(self.error, f"Interface {b_if} on {self.b.name} is already connected.")
            return
        self.values = {"a_iface": str(a_if), "b_iface": str(b_if), "label": self.label_edit.text().strip()}
        self.accept()


# ---------------------------------------------------------------------------
# Zones and VLANs
# ---------------------------------------------------------------------------


class ZonesVlansDialog(QDialog):
    """Edit the zone list and VLAN records of a project."""

    def __init__(self, project: Project, parent: QWidget | None = None):
        super().__init__(parent)
        self.work = project.clone()
        self.source_project = project
        self.setWindowTitle("Zones and VLANs")
        self.resize(760, 470)
        lay = _dialog_layout(self)
        lay.addWidget(make_label("NETWORK STRUCTURE", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        lay.addWidget(make_label("Zones and VLANs", font=theme.ui_font(17, "demibold")))
        lay.addWidget(make_label(
            "Zones define trust boundaries. VLAN records document subnets that are carried by switch ports.",
            muted=True, wrap=True, font=theme.ui_font(12)))

        from PySide6.QtWidgets import QTabWidget

        tabs = QTabWidget()
        lay.addWidget(tabs, 1)

        # -- zones tab
        zpage = QWidget()
        zl = vbox((8, 10, 8, 8), 8)
        zpage.setLayout(zl)
        self.zone_table = _table(["Name", "Trust (0-100)", "Colour", "Description"])
        self.zone_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.zone_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.zone_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.zone_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.zone_table.setColumnWidth(1, 84)
        self.zone_table.setColumnWidth(2, 76)
        zl.addWidget(self.zone_table, 1)
        zrow = hbox((0, 0, 0, 0), 8)
        add_z = button("Add zone", icon="plus")
        add_z.clicked.connect(self._add_zone)
        rm_z = button("Remove selected", variant="ghost", icon="trash")
        rm_z.clicked.connect(self._remove_zone)
        zrow.addWidget(add_z)
        zrow.addWidget(rm_z)
        zrow.addStretch(1)
        zl.addLayout(zrow)
        tabs.addTab(zpage, "Zones")

        # -- vlans tab
        vpage = QWidget()
        vl = vbox((8, 10, 8, 8), 8)
        vpage.setLayout(vl)
        self.vlan_table = _table(["VLAN ID", "Name", "Subnet (CIDR)", "Zone", "Description"])
        self.vlan_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.vlan_table.setColumnWidth(0, 70)
        vl.addWidget(self.vlan_table, 1)
        vrow = hbox((0, 0, 0, 0), 8)
        add_v = button("Add VLAN", icon="plus")
        add_v.clicked.connect(self._add_vlan)
        rm_v = button("Remove selected", variant="ghost", icon="trash")
        rm_v.clicked.connect(self._remove_vlan)
        vrow.addWidget(add_v)
        vrow.addWidget(rm_v)
        vrow.addStretch(1)
        vl.addLayout(vrow)
        tabs.addTab(vpage, "VLANs")

        self.error = _error_label()
        lay.addWidget(self.error)

        brow = hbox((0, 6, 0, 0), 8)
        brow.addStretch(1)
        cancel = button("Cancel", variant="ghost")
        cancel.clicked.connect(self.reject)
        save = button("Apply changes", variant="primary", icon="check")
        save.clicked.connect(self._on_accept)
        brow.addWidget(cancel)
        brow.addWidget(save)
        lay.addLayout(brow)

        self._zones_snapshot = [z.to_dict() for z in self.work.zones]
        self._vlans_snapshot = [v.to_dict() for v in self.work.vlans]
        self._fill_zones()
        self._fill_vlans()

    # -- zones table -------------------------------------------------------

    def _fill_zones(self) -> None:
        self.zone_table.setRowCount(0)
        for z in self.work.zones:
            r = self.zone_table.rowCount()
            self.zone_table.insertRow(r)
            name = QTableWidgetItem(z.name)
            name.setData(Qt.ItemDataRole.UserRole, z.id)
            self.zone_table.setItem(r, 0, name)
            self.zone_table.setItem(r, 1, QTableWidgetItem(str(z.trust)))
            self.zone_table.setItem(r, 2, QTableWidgetItem(z.color))
            self.zone_table.setItem(r, 3, QTableWidgetItem(z.description))

    def _add_zone(self) -> None:
        n = len(self.work.zones) + 1
        names = {self.zone_table.item(r, 0).text().strip().lower() for r in range(self.zone_table.rowCount()) if self.zone_table.item(r, 0)}
        while f"zone {n}" in names:
            n += 1
        r = self.zone_table.rowCount()
        self.zone_table.insertRow(r)
        item = QTableWidgetItem(f"Zone {n}")
        item.setData(Qt.ItemDataRole.UserRole, new_id("zone"))
        self.zone_table.setItem(r, 0, item)
        self.zone_table.setItem(r, 1, QTableWidgetItem("50"))
        self.zone_table.setItem(r, 2, QTableWidgetItem(zone_color_for_trust(50)))
        self.zone_table.setItem(r, 3, QTableWidgetItem(""))
        self.zone_table.setCurrentCell(r, 0)
        self.zone_table.editItem(item)

    def _remove_zone(self) -> None:
        row = self.zone_table.currentRow()
        if row < 0:
            _show_error(self.error, "Select a zone to remove.")
            return
        item = self.zone_table.item(row, 0)
        zone_id = item.data(Qt.ItemDataRole.UserRole) if item else ""
        used = [d.name for d in self.work.devices if d.zone == zone_id]
        if used:
            _show_error(self.error, f"Zone '{item.text()}' is used by {len(used)} device(s) ({', '.join(used[:4])}). "
                                    "Move those devices to another zone first.")
            return
        self.zone_table.removeRow(row)
        _show_error(self.error, "")

    # -- vlans table -------------------------------------------------------

    def _fill_vlans(self) -> None:
        self.vlan_table.setRowCount(0)
        for v in self.work.vlans:
            r = self.vlan_table.rowCount()
            self.vlan_table.insertRow(r)
            self._set_vlan_row(r, v.vid, v.name, v.cidr, v.zone, v.description, v.id)

    def _set_vlan_row(self, r: int, vid, name, cidr, zone_id, desc, vlan_id: str) -> None:
        vid_item = QTableWidgetItem(str(vid))
        vid_item.setData(Qt.ItemDataRole.UserRole, vlan_id)
        self.vlan_table.setItem(r, 0, vid_item)
        self.vlan_table.setItem(r, 1, QTableWidgetItem(name))
        self.vlan_table.setItem(r, 2, QTableWidgetItem(cidr))
        self.vlan_table.setItem(r, 4, QTableWidgetItem(desc))
        combo = QComboBox()
        combo.addItem("(none)", "")
        for z in self.work.zones:
            combo.addItem(z.name, z.id)
        idx = combo.findData(zone_id)
        combo.setCurrentIndex(idx if idx >= 0 else 0)
        self.vlan_table.setCellWidget(r, 3, combo)

    def _add_vlan(self) -> None:
        vids = []
        for r in range(self.vlan_table.rowCount()):
            try:
                vids.append(int(self.vlan_table.item(r, 0).text()))
            except (ValueError, AttributeError):
                continue
        vid = 1
        while vid in vids:
            vid += 1
        r = self.vlan_table.rowCount()
        self.vlan_table.insertRow(r)
        self._set_vlan_row(r, vid, f"VLAN {vid}", "", "", "", new_id("vlan"))
        self.vlan_table.setCurrentCell(r, 1)

    def _remove_vlan(self) -> None:
        row = self.vlan_table.currentRow()
        if row < 0:
            _show_error(self.error, "Select a VLAN record to remove.")
            return
        self.vlan_table.removeRow(row)
        _show_error(self.error, "")

    # -- accept ------------------------------------------------------------

    def _on_accept(self) -> None:
        zones: list[Zone] = []
        names: set[str] = set()
        for r in range(self.zone_table.rowCount()):
            name_item = self.zone_table.item(r, 0)
            trust_item = self.zone_table.item(r, 1)
            color_item = self.zone_table.item(r, 2)
            desc_item = self.zone_table.item(r, 3)
            name = (name_item.text() if name_item else "").strip()
            if not name:
                _show_error(self.error, f"Zone row {r + 1}: name must not be empty.")
                return
            if name.lower() in names:
                _show_error(self.error, f"Zone name '{name}' is used more than once.")
                return
            names.add(name.lower())
            try:
                trust = int((trust_item.text() if trust_item else "50").strip())
            except ValueError:
                _show_error(self.error, f"Zone '{name}': trust must be a whole number between 0 and 100.")
                return
            if not 0 <= trust <= 100:
                _show_error(self.error, f"Zone '{name}': trust must be between 0 and 100.")
                return
            color = (color_item.text() if color_item else "").strip()
            if not (len(color) == 7 and color.startswith("#")):
                color = zone_color_for_trust(trust)
            try:
                int(color[1:], 16)
            except ValueError:
                color = zone_color_for_trust(trust)
            zone_id = name_item.data(Qt.ItemDataRole.UserRole) or new_id("zone")
            zones.append(Zone(id=str(zone_id), name=name, trust=trust, color=color,
                              description=(desc_item.text() if desc_item else "").strip()))
        if not zones:
            _show_error(self.error, "At least one zone is required.")
            return

        zone_ids = {z.id for z in zones}
        vlans: list[VLAN] = []
        seen_vids: set[int] = set()
        for r in range(self.vlan_table.rowCount()):
            vid_item = self.vlan_table.item(r, 0)
            name_item = self.vlan_table.item(r, 1)
            cidr_item = self.vlan_table.item(r, 2)
            desc_item = self.vlan_table.item(r, 4)
            try:
                vid = int((vid_item.text() if vid_item else "").strip())
            except ValueError:
                _show_error(self.error, f"VLAN row {r + 1}: VLAN ID must be a whole number between 1 and 4094.")
                return
            if not 1 <= vid <= 4094:
                _show_error(self.error, f"VLAN row {r + 1}: VLAN ID {vid} is outside 1..4094.")
                return
            if vid in seen_vids:
                _show_error(self.error, f"VLAN ID {vid} is defined more than once.")
                return
            seen_vids.add(vid)
            name = (name_item.text() if name_item else "").strip() or f"VLAN {vid}"
            cidr = (cidr_item.text() if cidr_item else "").strip()
            if cidr and parse_network(cidr) is None:
                _show_error(self.error, f"VLAN {vid} '{name}': '{cidr}' is not a valid IPv4 network (example: 10.0.20.0/24).")
                return
            combo = self.vlan_table.cellWidget(r, 3)
            zone_id = combo.currentData() if isinstance(combo, QComboBox) else ""
            if zone_id and zone_id not in zone_ids:
                zone_id = ""
            vlans.append(VLAN(id=str(vid_item.data(Qt.ItemDataRole.UserRole) or new_id("vlan")), vid=vid, name=name,
                              cidr=cidr, zone=str(zone_id or ""), description=(desc_item.text() if desc_item else "").strip()))

        self.work.zones = zones
        self.work.vlans = vlans
        self.accept()


# ---------------------------------------------------------------------------
# Connectivity requirements
# ---------------------------------------------------------------------------


class RequirementsDialog(QDialog):
    """Edit the legitimate connectivity flows used by what-if analysis."""

    def __init__(self, project: Project, parent: QWidget | None = None):
        super().__init__(parent)
        self.work = project.clone()
        self.setWindowTitle("Connectivity requirements")
        self.resize(820, 460)
        lay = _dialog_layout(self)
        lay.addWidget(make_label("WHAT-IF BASELINE", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        lay.addWidget(make_label("Legitimate connectivity requirements", font=theme.ui_font(17, "demibold")))
        lay.addWidget(make_label(
            "These are the flows the network must allow. After a change, what-if analysis reports any required flow "
            "that was broken.", muted=True, wrap=True, font=theme.ui_font(12)))

        self.table = _table(["Requirement", "Source device", "Destination device", "Service", "Description"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        lay.addWidget(self.table, 1)

        row = hbox((0, 0, 0, 0), 8)
        add_b = button("Add requirement", icon="plus")
        add_b.clicked.connect(self._add_row)
        rm_b = button("Remove selected", variant="ghost", icon="trash")
        rm_b.clicked.connect(self._remove_row)
        row.addWidget(add_b)
        row.addWidget(rm_b)
        row.addStretch(1)
        lay.addLayout(row)

        self.error = _error_label()
        lay.addWidget(self.error)

        brow = hbox((0, 6, 0, 0), 8)
        brow.addStretch(1)
        cancel = button("Cancel", variant="ghost")
        cancel.clicked.connect(self.reject)
        save = button("Apply changes", variant="primary", icon="check")
        save.clicked.connect(self._on_accept)
        brow.addWidget(cancel)
        brow.addWidget(save)
        lay.addLayout(brow)

        for req in self.work.requirements:
            self._add_row(req)

    def _add_row(self, req: Requirement | None = None) -> None:
        r = self.table.rowCount()
        self.table.insertRow(r)
        self.table.setRowHeight(r, 38)
        req_id = req.id if req else new_id("req")
        name_item = QTableWidgetItem(req.name if req else "")
        name_item.setData(Qt.ItemDataRole.UserRole, req_id)
        self.table.setItem(r, 0, name_item)
        devices = sorted(self.work.devices, key=lambda d: d.name.lower())
        src = QComboBox()
        dst = QComboBox()
        for d in devices:
            src.addItem(f"{d.name} · {self.work.zone_name(d.zone)}", d.id)
            dst.addItem(f"{d.name} · {self.work.zone_name(d.zone)}", d.id)
        i = src.findData(req.source if req else "")
        src.setCurrentIndex(i if i >= 0 else (0 if devices else -1))
        i = dst.findData(req.destination if req else "")
        dst.setCurrentIndex(i if i >= 0 else (min(1, len(devices) - 1) if devices else -1))
        self.table.setCellWidget(r, 1, src)
        self.table.setCellWidget(r, 2, dst)
        svc = QComboBox()
        svc.addItem("Any service", ANY_SERVICE)
        for key in sorted(CATALOG, key=lambda k: CATALOG[k]["label"]):
            svc.addItem(f"{CATALOG[key]['label']} ({key})", key)
        i = svc.findData(req.service if req else ANY_SERVICE)
        svc.setCurrentIndex(i if i >= 0 else 0)
        self.table.setCellWidget(r, 3, svc)
        self.table.setItem(r, 4, QTableWidgetItem(req.description if req else ""))

    def _remove_row(self) -> None:
        row = self.table.currentRow()
        if row >= 0:
            self.table.removeRow(row)
            _show_error(self.error, "")

    def _on_accept(self) -> None:
        if not self.work.devices and self.table.rowCount() > 0:
            _show_error(self.error, "Add devices to the topology before defining requirements.")
            return
        reqs: list[Requirement] = []
        seen: set[tuple[str, str, str]] = set()
        for r in range(self.table.rowCount()):
            name_item = self.table.item(r, 0)
            desc_item = self.table.item(r, 4)
            src = self.table.cellWidget(r, 1)
            dst = self.table.cellWidget(r, 2)
            svc = self.table.cellWidget(r, 3)
            source = src.currentData() if isinstance(src, QComboBox) else None
            dest = dst.currentData() if isinstance(dst, QComboBox) else None
            service = svc.currentData() if isinstance(svc, QComboBox) else ANY_SERVICE
            if not source or not dest:
                _show_error(self.error, f"Row {r + 1}: choose a source and a destination device.")
                return
            if source == dest:
                _show_error(self.error, f"Row {r + 1}: source and destination must be different devices.")
                return
            key = (str(source), str(dest), str(service))
            if key in seen:
                _show_error(self.error, f"Row {r + 1}: this flow is already listed.")
                return
            seen.add(key)
            name = (name_item.text() if name_item else "").strip()
            sname = self.work.device(str(source)).name if self.work.device(str(source)) else str(source)
            dname = self.work.device(str(dest)).name if self.work.device(str(dest)) else str(dest)
            if not name:
                name = f"{sname} → {dname} ({service})"
            reqs.append(Requirement(id=str(name_item.data(Qt.ItemDataRole.UserRole) if name_item else new_id("req")),
                                    name=name, source=str(source), destination=str(dest), service=str(service),
                                    description=(desc_item.text() if desc_item else "").strip()))
        self.work.requirements = reqs
        self.accept()
