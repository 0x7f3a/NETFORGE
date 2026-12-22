"""Context-sensitive configuration inspector for devices, links and the project."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPlainTextEdit,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ..core.models import (
    APP_NAME,
    AUTH_LEVELS,
    CRITICALITY_LEVELS,
    DEVICE_KINDS,
    PROTOCOLS,
    SERVICE_CATALOG,
    Device,
    FirewallRule,
    Interface,
    Link,
    NatRule,
    Project,
    Service,
    StaticRoute,
    format_vlan_list,
    parse_network,
    parse_vlan_list,
    valid_ipv4,
)
from . import theme
from .widgets import button, hbox, make_label, section_label, vbox


class CommitTextEdit(QPlainTextEdit):
    """QPlainTextEdit that emits ``editingFinished`` when it loses focus."""

    editingFinished = Signal()

    def focusOutEvent(self, event):  # noqa: N802 - Qt API
        super().focusOutEvent(event)
        self.editingFinished.emit()


class CheckableCombo(QToolButton):
    """A compact dropdown with checkable items (empty selection = "Any")."""

    changed = Signal()

    def __init__(self, placeholder: str = "Any", parent: QWidget | None = None):
        super().__init__(parent)
        self._items: list[tuple[str, str]] = []
        self._checked: set[str] = set()
        self._placeholder = placeholder
        self._rebuilding = False
        self.setProperty("combo", True)
        self.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._menu = QMenu(self)
        self.setMenu(self._menu)
        self.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._update_text()

    def set_items(self, items: list[tuple[str, str]], checked: list[str] | None = None) -> None:
        self._items = list(items)
        valid = {v for v, _ in self._items}
        self._checked = {v for v in (checked or []) if v in valid}
        self._update_text()

    def values(self) -> list[str]:
        return [v for v, _ in self._items if v in self._checked]

    def set_values(self, values: list[str]) -> None:
        valid = {v for v, _ in self._items}
        self._checked = {v for v in values if v in valid}
        self._update_text()

    def _update_text(self) -> None:
        labels = [label for v, label in self._items if v in self._checked]
        if not labels:
            text = self._placeholder
        elif len(labels) <= 2:
            text = ", ".join(labels)
        else:
            text = ", ".join(labels[:2]) + f" +{len(labels) - 2}"
        self.setText(text + "  ▾")
        self.setToolTip(", ".join(labels) if labels else self._placeholder)

    def showMenu(self) -> None:  # noqa: N802 - Qt API
        self._rebuild()
        super().showMenu()

    def _rebuild(self) -> None:
        self._menu.clear()
        self._rebuilding = True
        if not self._items:
            act = self._menu.addAction("No options")
            act.setEnabled(False)
        for value, label in self._items:
            act = self._menu.addAction(label)
            act.setCheckable(True)
            act.setChecked(value in self._checked)
            act.toggled.connect(lambda checked, v=value: self._on_toggle(v, checked))
        self._rebuilding = False

    def _on_toggle(self, value: str, checked: bool) -> None:
        if self._rebuilding:
            return
        if checked:
            self._checked.add(value)
        else:
            self._checked.discard(value)
        self._update_text()
        self.changed.emit()


def _error_label() -> QLabel:
    lbl = make_label("", font=theme.ui_font(11), wrap=True)
    lbl.setStyleSheet(f"color: {theme.DANGER};")
    lbl.hide()
    return lbl


def _set_error(label: QLabel, message: str) -> None:
    label.setText(message)
    label.setVisible(bool(message))


def _make_combo(items: list[tuple[str, object]]) -> QComboBox:
    combo = QComboBox()
    for label, data in items:
        combo.addItem(label, data)
    return combo


def _select_combo(combo: QComboBox, data) -> None:
    idx = combo.findData(data)
    if idx < 0 and isinstance(data, str) and data:
        combo.addItem(f"{data} (missing)", data)
        idx = combo.count() - 1
    combo.setCurrentIndex(idx if idx >= 0 else 0)


def _grid() -> QGridLayout:
    grid = QGridLayout()
    grid.setContentsMargins(0, 0, 0, 0)
    grid.setHorizontalSpacing(8)
    grid.setVerticalSpacing(6)
    grid.setColumnStretch(1, 1)
    grid.setColumnMinimumWidth(0, 86)
    return grid


def _grid_label(text: str) -> QLabel:
    lbl = make_label(text, font=theme.ui_font(11), muted=True)
    lbl.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    return lbl


def _inset_frame() -> QFrame:
    frame = QFrame()
    frame.setObjectName("inset")
    return frame


class InspectorPanel(QWidget):
    """Right-hand configuration panel driven by the current canvas selection."""

    modelChanged = Signal(str)
    deleteDeviceRequested = Signal(str)
    deleteLinkRequested = Signal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.project: Project | None = None
        self._loading = False
        self._kind: str | None = None  # "device" | "link" | None
        self._id: str | None = None
        self._iface_name: str | None = None
        self._svc_id: str | None = None
        self._rule_id: str | None = None
        self._nat_id: str | None = None
        self._route_index: int | None = None
        self.setMinimumWidth(340)

        root = vbox((0, 0, 0, 0), 0)
        self.setLayout(root)
        self.stack = QStackedWidget()
        root.addWidget(self.stack)

        self.page_empty = self._build_project_page()
        self.page_device = self._wrap_scroll(self._build_device_page())
        self.page_link = self._wrap_scroll(self._build_link_page())
        self.stack.addWidget(self.page_empty)
        self.stack.addWidget(self.page_device)
        self.stack.addWidget(self.page_link)
        self.stack.setCurrentIndex(0)

    # ------------------------------------------------------------------ util

    @staticmethod
    def _wrap_scroll(widget: QWidget) -> QScrollArea:
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        area.setWidget(widget)
        return area

    def _device(self) -> Device | None:
        if self.project and self._kind == "device" and self._id:
            return self.project.device(self._id)
        return None

    def _link(self) -> Link | None:
        if self.project and self._kind == "link" and self._id:
            return self.project.link(self._id)
        return None

    def _emit(self, description: str) -> None:
        self.modelChanged.emit(description)

    # --------------------------------------------------------------- project page

    def _build_project_page(self) -> QWidget:
        page = QWidget()
        lay = vbox((16, 14, 16, 16), 8)
        page.setLayout(lay)
        lay.addWidget(make_label("INSPECTOR", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        lay.addWidget(make_label("Project", object_name="cardTitle"))
        lay.addWidget(make_label(
            "Select a device or a link on the canvas to configure it. Drag devices to arrange the topology.",
            muted=True, wrap=True, font=theme.ui_font(12)))
        lay.addWidget(section_label("Project name"))
        self.proj_name = QLineEdit()
        self.proj_name.editingFinished.connect(self._apply_project_name)
        lay.addWidget(self.proj_name)
        lay.addWidget(section_label("Description"))
        self.proj_desc = CommitTextEdit()
        self.proj_desc.setFixedHeight(76)
        self.proj_desc.setPlaceholderText("Purpose, scope, environment ...")
        self.proj_desc.editingFinished.connect(self._apply_project_desc)
        lay.addWidget(self.proj_desc)
        self.proj_error = _error_label()
        lay.addWidget(self.proj_error)
        self.proj_stats = make_label("", font=theme.ui_font(11, mono=True), muted=True, wrap=True)
        lay.addWidget(self.proj_stats)
        lay.addWidget(make_label("All modelled data stays local. Simulation runs on the abstract model only.",
                                 faint=True, wrap=True, font=theme.ui_font(11)))
        return page

    def _load_project_page(self) -> None:
        if self.project is None:
            return
        self._loading = True
        self.proj_name.setText(self.project.name)
        self.proj_desc.setPlainText(self.project.description)
        p = self.project
        n_svc = sum(len(d.enabled_services()) for d in p.devices)
        self.proj_stats.setText(
            f"devices     {len(p.devices)}\nlinks       {len(p.links)}\nzones       {len(p.zones)}\n"
            f"vlans       {len(p.vlans)}\nsubnets     {len(p.derived_subnets())}\nservices    {n_svc}\n"
            f"requirements {len(p.requirements)}"
        )
        _set_error(self.proj_error, "")
        self._loading = False

    def _apply_project_name(self) -> None:
        if self._loading or self.project is None:
            return
        name = self.proj_name.text().strip()
        if not name:
            _set_error(self.proj_error, "Project name must not be empty.")
            self.proj_name.setText(self.project.name)
            return
        if name != self.project.name:
            self.project.name = name
            _set_error(self.proj_error, "")
            self._emit(f"Renamed project to '{name}'")

    def _apply_project_desc(self) -> None:
        if self._loading or self.project is None:
            return
        desc = self.proj_desc.toPlainText().strip()
        if desc != self.project.description:
            self.project.description = desc
            self._emit("Updated project description")

    # --------------------------------------------------------------- link page

    def _build_link_page(self) -> QWidget:
        page = QWidget()
        lay = vbox((16, 14, 16, 16), 8)
        page.setLayout(lay)
        head = hbox((0, 0, 0, 0), 8)
        head.addWidget(make_label("LINK", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        head.addStretch(1)
        self.link_delete_btn = button("Delete", variant="danger", icon="trash")
        self.link_delete_btn.clicked.connect(self._request_delete_link)
        head.addWidget(self.link_delete_btn)
        lay.addLayout(head)
        self.link_title = make_label("", object_name="cardTitle", wrap=True)
        lay.addWidget(self.link_title)
        self.link_endpoints = make_label("", font=theme.ui_font(11, mono=True), muted=True, wrap=True)
        lay.addWidget(self.link_endpoints)
        lay.addWidget(section_label("Label"))
        self.link_label_edit = QLineEdit()
        self.link_label_edit.setPlaceholderText("e.g. Uplink, Transit, SPAN ...")
        self.link_label_edit.editingFinished.connect(self._apply_link_label)
        lay.addWidget(self.link_label_edit)
        self.link_enabled = QCheckBox("Link is enabled")
        self.link_enabled.toggled.connect(self._apply_link_enabled)
        lay.addWidget(self.link_enabled)
        lay.addWidget(make_label(
            "To change the interfaces of a link, delete it and create it again with the connect tool.",
            faint=True, wrap=True, font=theme.ui_font(11)))
        return page

    def _request_delete_link(self) -> None:
        if self._kind == "link" and self._id:
            self.deleteLinkRequested.emit(self._id)

    def _load_link(self) -> None:
        link = self._link()
        if link is None or self.project is None:
            self._show_empty()
            return
        a, b = self.project.device(link.a_device), self.project.device(link.b_device)
        an = a.name if a else link.a_device
        bn = b.name if b else link.b_device
        self.link_title.setText(f"{an}  ↔  {bn}")
        self.link_endpoints.setText(f"{an}:{link.a_iface}\n{bn}:{link.b_iface}  ·  id {link.id}")
        self._loading = True
        self.link_label_edit.setText(link.label)
        self.link_enabled.setChecked(link.enabled)
        self._loading = False

    def _apply_link_label(self) -> None:
        link = self._link()
        if self._loading or link is None:
            return
        label = self.link_label_edit.text().strip()
        if label != link.label:
            link.label = label
            self._emit("Updated link label")

    def _apply_link_enabled(self, checked: bool) -> None:
        link = self._link()
        if self._loading or link is None:
            return
        if link.enabled != checked:
            link.enabled = checked
            self._emit(f"{'Enabled' if checked else 'Disabled'} link {link.id}")

    # --------------------------------------------------------------- device page

    def _build_device_page(self) -> QWidget:
        page = QWidget()
        lay = vbox((14, 12, 14, 18), 8)
        page.setLayout(lay)

        head = hbox((0, 0, 0, 0), 8)
        self.dev_kind_chip = make_label("DEVICE", font=theme.ui_font(10, "demibold", letter_spacing=1.8), gold=True)
        head.addWidget(self.dev_kind_chip)
        head.addStretch(1)
        self.dev_delete_btn = button("Delete", variant="danger", icon="trash", tooltip="Delete this device and its links")
        self.dev_delete_btn.clicked.connect(self._request_delete_device)
        head.addWidget(self.dev_delete_btn)
        lay.addLayout(head)

        self.dev_name = QLineEdit()
        self.dev_name.setFont(theme.ui_font(16, "demibold"))
        self.dev_name.setStyleSheet(f"QLineEdit {{ background: transparent; border: 1px solid transparent; padding: 3px 0; }}"
                                    f"QLineEdit:focus {{ border-bottom: 1px solid {theme.GOLD_DEEP}; }}")
        self.dev_name.editingFinished.connect(self._apply_device_name)
        lay.addWidget(self.dev_name)
        self.dev_error = _error_label()
        lay.addWidget(self.dev_error)

        row = hbox((0, 0, 0, 0), 8)
        zcol = vbox((0, 0, 0, 0), 3)
        zcol.addWidget(section_label("Zone"))
        self.dev_zone = QComboBox()
        self.dev_zone.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.dev_zone.currentIndexChanged.connect(self._apply_device_zone)
        zcol.addWidget(self.dev_zone)
        row.addLayout(zcol, 3)
        ccol = vbox((0, 0, 0, 0), 3)
        ccol.addWidget(section_label("Criticality"))
        self.dev_crit = _make_combo([(label, key) for key, (label, _) in CRITICALITY_LEVELS.items()])
        self.dev_crit.currentIndexChanged.connect(self._apply_device_crit)
        ccol.addWidget(self.dev_crit)
        row.addLayout(ccol, 2)
        lay.addLayout(row)

        self.dev_policy_box = QWidget()
        pbox = vbox((0, 0, 0, 0), 6)
        self.dev_policy_box.setLayout(pbox)
        prow = hbox((0, 0, 0, 0), 10)
        dcol = vbox((0, 0, 0, 0), 3)
        dcol.addWidget(section_label("Default action"))
        self.dev_default = _make_combo([("Deny (recommended)", "deny"), ("Allow (permissive)", "allow")])
        self.dev_default.currentIndexChanged.connect(self._apply_device_policy)
        dcol.addWidget(self.dev_default)
        prow.addLayout(dcol, 1)
        chk = vbox((0, 0, 0, 0), 5)
        chk.addWidget(section_label("Options"))
        self.dev_logging = QCheckBox("Logging")
        self.dev_logging.toggled.connect(self._apply_device_policy)
        self.dev_inspection = QCheckBox("Inspection")
        self.dev_inspection.toggled.connect(self._apply_device_policy)
        self.dev_stateful = QCheckBox("Stateful")
        self.dev_stateful.setToolTip("Allow reply traffic for flows that the firewall permitted (connection tracking)")
        self.dev_stateful.toggled.connect(self._apply_device_policy)
        chk.addWidget(self.dev_logging)
        chk.addWidget(self.dev_inspection)
        chk.addWidget(self.dev_stateful)
        prow.addLayout(chk, 1)
        pbox.addLayout(prow)
        lay.addWidget(self.dev_policy_box)

        lay.addWidget(section_label("Notes"))
        self.dev_notes = CommitTextEdit()
        self.dev_notes.setFixedHeight(48)
        self.dev_notes.setPlaceholderText("Optional remarks ...")
        self.dev_notes.editingFinished.connect(self._apply_device_notes)
        lay.addWidget(self.dev_notes)

        # ---- interfaces -------------------------------------------------
        lay.addWidget(self._divider())
        lay.addWidget(section_label("Interfaces"))
        self.iface_list = QListWidget()
        self.iface_list.setFixedHeight(104)
        self.iface_list.currentRowChanged.connect(self._on_iface_selected)
        lay.addWidget(self.iface_list)
        btns = hbox((0, 0, 0, 0), 6)
        b = button("Add interface", icon="plus")
        b.clicked.connect(self._add_iface)
        btns.addWidget(b)
        b = button("Remove", variant="ghost", icon="trash")
        b.clicked.connect(self._remove_iface)
        btns.addWidget(b)
        btns.addStretch(1)
        lay.addLayout(btns)

        self.iface_form = _inset_frame()
        lay.addWidget(self.iface_form)
        fg = _grid()
        self.iface_form.setLayout(fg)

        self.if_name = QLineEdit()
        self.if_name.editingFinished.connect(self._apply_iface_name)
        fg.addWidget(_grid_label("Name"), 0, 0)
        fg.addWidget(self.if_name, 0, 1)

        self.if_l3_widget = QWidget()
        l3 = hbox((0, 0, 0, 0), 6)
        self.if_l3_widget.setLayout(l3)
        self.if_ip = QLineEdit()
        self.if_ip.setPlaceholderText("10.0.0.10")
        self.if_ip.editingFinished.connect(self._apply_iface_l3)
        self.if_prefix = QSpinBox()
        self.if_prefix.setRange(0, 32)
        self.if_prefix.setValue(24)
        self.if_prefix.setFixedWidth(62)
        self.if_prefix.setToolTip("Prefix length (CIDR)")
        self.if_prefix.valueChanged.connect(self._apply_iface_l3)
        l3.addWidget(self.if_ip, 1)
        l3.addWidget(make_label("/", font=theme.ui_font(13), muted=True))
        l3.addWidget(self.if_prefix)
        fg.addWidget(self.if_l3_widget, 1, 1)

        self.if_sw_widget = QWidget()
        sw = vbox((0, 0, 0, 0), 6)
        self.if_sw_widget.setLayout(sw)
        swrow = hbox((0, 0, 0, 0), 6)
        self.if_mode_label = make_label("Mode", font=theme.ui_font(11), muted=True)
        self.if_mode = _make_combo([("Access", "access"), ("Trunk", "trunk")])
        self.if_mode.currentIndexChanged.connect(self._apply_iface_mode)
        self.if_vlan_label = make_label("VLAN", font=theme.ui_font(11), muted=True)
        self.if_vlan = QSpinBox()
        self.if_vlan.setRange(1, 4094)
        self.if_vlan.setFixedWidth(78)
        self.if_vlan.valueChanged.connect(self._apply_iface_vlan)
        swrow.addWidget(self.if_mode_label)
        swrow.addWidget(self.if_mode)
        swrow.addSpacing(4)
        swrow.addWidget(self.if_vlan_label)
        swrow.addWidget(self.if_vlan)
        swrow.addStretch(1)
        sw.addLayout(swrow)
        self.if_trunk_widget = QWidget()
        tw = hbox((0, 0, 0, 0), 6)
        self.if_trunk_widget.setLayout(tw)
        tw.addWidget(make_label("Trunk VLANs", font=theme.ui_font(11), muted=True))
        self.if_trunk = QLineEdit()
        self.if_trunk.setPlaceholderText("10, 20, 30-32")
        self.if_trunk.editingFinished.connect(self._apply_iface_trunk)
        tw.addWidget(self.if_trunk, 1)
        sw.addWidget(self.if_trunk_widget)
        fg.addWidget(self.if_sw_widget, 2, 1)

        self.if_desc = QLineEdit()
        self.if_desc.editingFinished.connect(self._apply_iface_desc)
        fg.addWidget(_grid_label("Description"), 3, 0)
        fg.addWidget(self.if_desc, 3, 1)

        self.if_enabled = QCheckBox("Enabled")
        self.if_enabled.toggled.connect(self._apply_iface_enabled)
        fg.addWidget(self.if_enabled, 4, 1)
        self.if_error = _error_label()
        fg.addWidget(self.if_error, 5, 0, 1, 2)

        # ---- services ---------------------------------------------------
        self.svc_section = QWidget()
        sl = vbox((0, 0, 0, 0), 8)
        self.svc_section.setLayout(sl)
        sl.addWidget(self._divider())
        sl.addWidget(section_label("Services"))
        self.svc_list = QListWidget()
        self.svc_list.setFixedHeight(96)
        self.svc_list.currentRowChanged.connect(self._on_svc_selected)
        sl.addWidget(self.svc_list)
        btns = hbox((0, 0, 0, 0), 6)
        b = button("Add service", icon="plus")
        b.clicked.connect(self._add_service)
        btns.addWidget(b)
        b = button("Remove", variant="ghost", icon="trash")
        b.clicked.connect(self._remove_service)
        btns.addWidget(b)
        btns.addStretch(1)
        sl.addLayout(btns)

        self.svc_form = _inset_frame()
        sl.addWidget(self.svc_form)
        sg = _grid()
        self.svc_form.setLayout(sg)
        self.svc_type = QComboBox()
        for key in sorted(SERVICE_CATALOG, key=lambda k: SERVICE_CATALOG[k]["label"]):
            self.svc_type.addItem(f"{SERVICE_CATALOG[key]['label']}  ({key})", key)
        self.svc_type.currentIndexChanged.connect(self._apply_svc_type)
        sg.addWidget(_grid_label("Type"), 0, 0)
        sg.addWidget(self.svc_type, 0, 1)

        pp = hbox((0, 0, 0, 0), 6)
        self.svc_port = QSpinBox()
        self.svc_port.setRange(1, 65535)
        self.svc_port.setFixedWidth(86)
        self.svc_port.valueChanged.connect(self._apply_svc_fields)
        self.svc_proto = _make_combo([("TCP", "tcp"), ("UDP", "udp")])
        self.svc_proto.currentIndexChanged.connect(self._apply_svc_fields)
        pp.addWidget(self.svc_port)
        pp.addWidget(self.svc_proto)
        pp.addStretch(1)
        sg.addWidget(_grid_label("Port"), 1, 0)
        sg.addLayout(pp, 1, 1)

        ep = hbox((0, 0, 0, 0), 6)
        self.svc_exposure = _make_combo([("Internal", "internal"), ("Public (published)", "public")])
        self.svc_exposure.currentIndexChanged.connect(self._apply_svc_fields)
        self.svc_auth = _make_combo([(label, key) for key, label in AUTH_LEVELS.items()])
        self.svc_auth.currentIndexChanged.connect(self._apply_svc_fields)
        ep.addWidget(self.svc_exposure, 1)
        ep.addWidget(self.svc_auth, 1)
        sg.addWidget(_grid_label("Exposure"), 2, 0)
        sg.addLayout(ep, 2, 1)

        self.svc_encrypted = QCheckBox("Encrypted (not cleartext)")
        self.svc_encrypted.toggled.connect(self._apply_svc_fields)
        sg.addWidget(self.svc_encrypted, 3, 1)

        self.svc_bound = QComboBox()
        self.svc_bound.currentIndexChanged.connect(self._apply_svc_fields)
        sg.addWidget(_grid_label("Bound to"), 4, 0)
        sg.addWidget(self.svc_bound, 4, 1)

        self.svc_enabled = QCheckBox("Service is enabled")
        self.svc_enabled.toggled.connect(self._apply_svc_fields)
        sg.addWidget(self.svc_enabled, 5, 1)
        self.svc_desc = QLineEdit()
        self.svc_desc.editingFinished.connect(self._apply_svc_fields)
        sg.addWidget(_grid_label("Description"), 6, 0)
        sg.addWidget(self.svc_desc, 6, 1)
        self.svc_error = _error_label()
        sg.addWidget(self.svc_error, 7, 0, 1, 2)
        lay.addWidget(self.svc_section)

        # ---- static routes ----------------------------------------------
        self.route_section = QWidget()
        rl = vbox((0, 0, 0, 0), 8)
        self.route_section.setLayout(rl)
        rl.addWidget(self._divider())
        rl.addWidget(section_label("Static routes"))
        self.route_list = QListWidget()
        self.route_list.setFixedHeight(74)
        self.route_list.currentRowChanged.connect(self._on_route_selected)
        rl.addWidget(self.route_list)
        btns = hbox((0, 0, 0, 0), 6)
        b = button("Add route", icon="plus")
        b.clicked.connect(self._add_route)
        btns.addWidget(b)
        b = button("Remove", variant="ghost", icon="trash")
        b.clicked.connect(self._remove_route)
        btns.addWidget(b)
        btns.addStretch(1)
        rl.addLayout(btns)
        self.route_form = _inset_frame()
        rl.addWidget(self.route_form)
        rg = _grid()
        self.route_form.setLayout(rg)
        self.route_dest = QLineEdit()
        self.route_dest.setPlaceholderText("0.0.0.0/0")
        self.route_dest.editingFinished.connect(self._apply_route)
        self.route_iface = QComboBox()
        self.route_iface.currentIndexChanged.connect(self._apply_route)
        self.route_iface_label = _grid_label("Destination")
        rg.addWidget(self.route_iface_label, 0, 0)
        rg.addWidget(self.route_dest, 0, 1)
        rg.addWidget(_grid_label("Interface"), 1, 0)
        rg.addWidget(self.route_iface, 1, 1)
        self.route_desc = QLineEdit()
        self.route_desc.editingFinished.connect(self._apply_route)
        rg.addWidget(_grid_label("Description"), 2, 0)
        rg.addWidget(self.route_desc, 2, 1)
        self.route_error = _error_label()
        rg.addWidget(self.route_error, 3, 0, 1, 2)
        lay.addWidget(self.route_section)

        # ---- rules ------------------------------------------------------
        self.rules_section = QWidget()
        fl = vbox((0, 0, 0, 0), 8)
        self.rules_section.setLayout(fl)
        fl.addWidget(self._divider())
        self.rules_title = section_label("Firewall rules")
        fl.addWidget(self.rules_title)
        hint = make_label("Rules are evaluated in order; the first match wins. Empty fields match any value.",
                          faint=True, wrap=True, font=theme.ui_font(11))
        fl.addWidget(hint)
        self.rule_list = QListWidget()
        self.rule_list.setFixedHeight(122)
        self.rule_list.currentRowChanged.connect(self._on_rule_selected)
        fl.addWidget(self.rule_list)
        btns = hbox((0, 0, 0, 0), 6)
        b = button("Add rule", icon="plus")
        b.clicked.connect(self._add_rule)
        btns.addWidget(b)
        b = button("Remove", variant="ghost", icon="trash")
        b.clicked.connect(self._remove_rule)
        btns.addWidget(b)
        b = button("", variant="ghost", icon="up", tooltip="Move rule up")
        b.clicked.connect(lambda: self._move_rule(-1))
        btns.addWidget(b)
        b = button("", variant="ghost", icon="down", tooltip="Move rule down")
        b.clicked.connect(lambda: self._move_rule(1))
        btns.addWidget(b)
        btns.addStretch(1)
        fl.addLayout(btns)

        self.rule_form = _inset_frame()
        fl.addWidget(self.rule_form)
        fg = _grid()
        self.rule_form.setLayout(fg)

        r0 = hbox((0, 0, 0, 0), 8)
        self.rule_enabled = QCheckBox("Enabled")
        self.rule_enabled.toggled.connect(self._apply_rule_fields)
        self.rule_action = _make_combo([("Allow", "allow"), ("Deny", "deny")])
        self.rule_action.currentIndexChanged.connect(self._apply_rule_fields)
        self.rule_logging = QCheckBox("Log")
        self.rule_logging.toggled.connect(self._apply_rule_fields)
        r0.addWidget(self.rule_enabled)
        r0.addWidget(self.rule_action)
        r0.addStretch(1)
        r0.addWidget(self.rule_logging)
        fg.addWidget(_grid_label("Policy"), 0, 0)
        fg.addLayout(r0, 0, 1)

        self.rule_name = QLineEdit()
        self.rule_name.editingFinished.connect(self._apply_rule_fields)
        fg.addWidget(_grid_label("Name"), 1, 0)
        fg.addWidget(self.rule_name, 1, 1)

        self.rule_src_zones = CheckableCombo("Any zone")
        self.rule_src_zones.changed.connect(self._apply_rule_combos)
        fg.addWidget(_grid_label("Source zones"), 2, 0)
        fg.addWidget(self.rule_src_zones, 2, 1)

        self.rule_src_cidrs = QLineEdit()
        self.rule_src_cidrs.setPlaceholderText("any · e.g. 10.0.0.0/8, 192.168.1.0/24")
        self.rule_src_cidrs.editingFinished.connect(self._apply_rule_cidrs)
        fg.addWidget(_grid_label("Source nets"), 3, 0)
        fg.addWidget(self.rule_src_cidrs, 3, 1)

        self.rule_dst_zones = CheckableCombo("Any zone")
        self.rule_dst_zones.changed.connect(self._apply_rule_combos)
        fg.addWidget(_grid_label("Dest. zones"), 4, 0)
        fg.addWidget(self.rule_dst_zones, 4, 1)

        self.rule_dst_cidrs = QLineEdit()
        self.rule_dst_cidrs.setPlaceholderText("any · e.g. 10.10.10.10/32")
        self.rule_dst_cidrs.editingFinished.connect(self._apply_rule_cidrs)
        fg.addWidget(_grid_label("Dest. nets"), 5, 0)
        fg.addWidget(self.rule_dst_cidrs, 5, 1)

        self.rule_services = CheckableCombo("Any service")
        self.rule_services.changed.connect(self._apply_rule_combos)
        fg.addWidget(_grid_label("Services"), 6, 0)
        fg.addWidget(self.rule_services, 6, 1)

        self.rule_protocol = _make_combo([("Any protocol", "any"), ("TCP", "tcp"), ("UDP", "udp")])
        self.rule_protocol.currentIndexChanged.connect(self._apply_rule_fields)
        fg.addWidget(_grid_label("Protocol"), 7, 0)
        fg.addWidget(self.rule_protocol, 7, 1)

        self.rule_desc = QLineEdit()
        self.rule_desc.editingFinished.connect(self._apply_rule_fields)
        fg.addWidget(_grid_label("Description"), 8, 0)
        fg.addWidget(self.rule_desc, 8, 1)
        self.rule_error = _error_label()
        fg.addWidget(self.rule_error, 9, 0, 1, 2)
        lay.addWidget(self.rules_section)

        # ---- NAT rules ---------------------------------------------------
        self.nat_section = QWidget()
        nl = vbox((0, 0, 0, 0), 8)
        self.nat_section.setLayout(nl)
        nl.addWidget(self._divider())
        nl.addWidget(section_label("NAT rules"))
        nl.addWidget(make_label(
            "DNAT rewrites the destination address (one published public IP to an internal host) before the policy lookup. "
            "SNAT rewrites the source address on egress; leave Translate to empty to use the egress interface address. "
            "The first matching rule wins.",
            faint=True, wrap=True, font=theme.ui_font(11),
        ))
        self.nat_list = QListWidget()
        self.nat_list.setFixedHeight(84)
        self.nat_list.currentRowChanged.connect(self._on_nat_selected)
        nl.addWidget(self.nat_list)
        nbtns = hbox((0, 0, 0, 0), 6)
        for label, kind in (("Add DNAT", "dnat"), ("Add SNAT", "snat")):
            b = button(label, icon="plus")
            b.clicked.connect(lambda checked=False, k=kind: self._add_nat(k))
            nbtns.addWidget(b)
        b = button("Remove", variant="ghost", icon="trash")
        b.clicked.connect(self._remove_nat)
        nbtns.addWidget(b)
        nbtns.addStretch(1)
        nl.addLayout(nbtns)

        self.nat_form = _inset_frame()
        nl.addWidget(self.nat_form)
        ng = _grid()
        self.nat_form.setLayout(ng)
        n0 = hbox((0, 0, 0, 0), 8)
        self.nat_enabled = QCheckBox("Enabled")
        self.nat_enabled.toggled.connect(self._apply_nat_fields)
        self.nat_kind = _make_combo([("DNAT (publish)", "dnat"), ("SNAT (source)", "snat")])
        self.nat_kind.currentIndexChanged.connect(self._apply_nat_fields)
        n0.addWidget(self.nat_enabled)
        n0.addWidget(self.nat_kind)
        n0.addStretch(1)
        ng.addWidget(_grid_label("Type"), 0, 0)
        ng.addLayout(n0, 0, 1)
        self.nat_name = QLineEdit()
        self.nat_name.editingFinished.connect(self._apply_nat_fields)
        ng.addWidget(_grid_label("Name"), 1, 0)
        ng.addWidget(self.nat_name, 1, 1)
        self.nat_match = QLineEdit()
        self.nat_match.setPlaceholderText("DNAT: public IP · SNAT: source CIDR (empty = any)")
        self.nat_match.editingFinished.connect(self._apply_nat_fields)
        ng.addWidget(_grid_label("Match"), 2, 0)
        ng.addWidget(self.nat_match, 2, 1)
        self.nat_target = QLineEdit()
        self.nat_target.setPlaceholderText("DNAT: internal IP · SNAT: translated IP (empty = egress IP)")
        self.nat_target.editingFinished.connect(self._apply_nat_fields)
        ng.addWidget(_grid_label("Translate to"), 3, 0)
        ng.addWidget(self.nat_target, 3, 1)
        self.nat_iface = QComboBox()
        self.nat_iface.currentIndexChanged.connect(self._apply_nat_fields)
        ng.addWidget(_grid_label("Interface"), 4, 0)
        ng.addWidget(self.nat_iface, 4, 1)
        self.nat_desc = QLineEdit()
        self.nat_desc.editingFinished.connect(self._apply_nat_fields)
        ng.addWidget(_grid_label("Description"), 5, 0)
        ng.addWidget(self.nat_desc, 5, 1)
        self.nat_error = _error_label()
        ng.addWidget(self.nat_error, 6, 0, 1, 2)
        lay.addWidget(self.nat_section)

        lay.addStretch(1)
        return page

    @staticmethod
    def _divider() -> QFrame:
        line = QFrame()
        line.setObjectName("divider")
        line.setFixedHeight(1)
        return line

    def _request_delete_device(self) -> None:
        if self._kind == "device" and self._id:
            self.deleteDeviceRequested.emit(self._id)

    # ---------------------------------------------------------- selection API

    def clear_selection(self) -> None:
        self._kind = None
        self._id = None
        self._show_empty()

    def select_device(self, device_id: str) -> None:
        if self.project is None or self.project.device(device_id) is None:
            return
        self._kind = "device"
        self._id = device_id
        self._load_device()
        self.stack.setCurrentIndex(1)

    def select_link(self, link_id: str) -> None:
        if self.project is None or self.project.link(link_id) is None:
            return
        self._kind = "link"
        self._id = link_id
        self._load_link()
        self.stack.setCurrentIndex(2)

    def set_project(self, project: Project) -> None:
        """Attach a project (after load, import or structural change)."""
        self.project = project
        self._load_project_page()
        if self._kind == "device" and project.device(self._id or ""):
            self._load_device()
            self.stack.setCurrentIndex(1)
        elif self._kind == "link" and project.link(self._id or ""):
            self._load_link()
            self.stack.setCurrentIndex(2)
        else:
            self._kind = None
            self._id = None
            self._show_empty()

    def _show_empty(self) -> None:
        self._load_project_page()
        self.stack.setCurrentIndex(0)

    # ---------------------------------------------------------- device general

    def _load_device(self) -> None:
        dev = self._device()
        if dev is None or self.project is None:
            self._show_empty()
            return
        self._loading = True
        try:
            self.dev_kind_chip.setText(DEVICE_KINDS.get(dev.kind, {}).get("label", dev.kind).upper())
            self.dev_name.setText(dev.name)
            _set_error(self.dev_error, "")
            self.dev_zone.blockSignals(True)
            self.dev_zone.clear()
            for z in self.project.zones:
                self.dev_zone.addItem(f"{z.name}  ·  trust {z.trust}", z.id)
            _select_combo(self.dev_zone, dev.zone)
            self.dev_zone.blockSignals(False)
            self.dev_crit.setCurrentIndex(max(0, self.dev_crit.findData(dev.criticality)))
            is_policy_kind = dev.kind in ("firewall", "router")
            self.dev_policy_box.setVisible(is_policy_kind)
            self.dev_default.setCurrentIndex(max(0, self.dev_default.findData(dev.default_action)))
            self.dev_logging.setChecked(dev.logging)
            self.dev_inspection.setVisible(dev.kind == "firewall")
            self.dev_inspection.setChecked(dev.inspection)
            self.dev_stateful.setVisible(dev.kind == "firewall")
            self.dev_stateful.setChecked(dev.stateful)
            self.dev_notes.setPlainText(dev.notes)

            self.svc_section.setVisible(dev.kind in ("server", "workstation", "router", "firewall"))
            self.route_section.setVisible(dev.kind in ("router", "firewall"))
            self.rules_section.setVisible(dev.kind in ("router", "firewall"))
            self.rules_title.setText("ACL RULES" if dev.kind == "router" else "FIREWALL RULES")
            self.nat_section.setVisible(dev.kind in ("router", "firewall"))

            self._iface_name = dev.interfaces[0].name if dev.interfaces else None
            self._populate_iface_list(self._iface_name)
            self._svc_id = None
            self._populate_svc_list()
            self._route_index = None
            self._populate_route_list()
            self._rule_id = None
            self._populate_rule_list()
            self._nat_id = None
            self._populate_nat_list()
        finally:
            self._loading = False
        self._load_iface_form()
        self._load_svc_form()
        self._load_route_form()
        self._load_rule_form()
        self._load_nat_form()

    def _apply_device_name(self) -> None:
        dev = self._device()
        if self._loading or dev is None or self.project is None:
            return
        new = self.dev_name.text().strip()
        if not new:
            _set_error(self.dev_error, "Device name must not be empty.")
            self.dev_name.setText(dev.name)
            return
        other = self.project.device_by_name(new)
        if other is not None and other.id != dev.id:
            _set_error(self.dev_error, f"Another device is already named '{new}'.")
            self.dev_name.setText(dev.name)
            return
        _set_error(self.dev_error, "")
        if new != dev.name:
            old = dev.name
            dev.name = new
            self._emit(f"Renamed {old} to {new}")

    def _apply_device_zone(self, *_args) -> None:
        dev = self._device()
        if self._loading or dev is None:
            return
        zone_id = self.dev_zone.currentData()
        if zone_id and zone_id != dev.zone:
            dev.zone = str(zone_id)
            self._emit(f"Changed zone of {dev.name} to {self.project.zone_name(dev.zone)}")

    def _apply_device_crit(self, *_args) -> None:
        dev = self._device()
        if self._loading or dev is None:
            return
        val = self.dev_crit.currentData()
        if val and val != dev.criticality:
            dev.criticality = str(val)
            self._emit(f"Set criticality of {dev.name} to {val}")

    def _apply_device_policy(self, *_args) -> None:
        dev = self._device()
        if self._loading or dev is None:
            return
        changed = False
        if dev.kind in ("firewall", "router"):
            val = str(self.dev_default.currentData() or "deny")
            if dev.default_action != val:
                dev.default_action = val
                changed = True
        if dev.logging != self.dev_logging.isChecked():
            dev.logging = self.dev_logging.isChecked()
            changed = True
        if dev.inspection != self.dev_inspection.isChecked():
            dev.inspection = self.dev_inspection.isChecked()
            changed = True
        if dev.kind == "firewall" and dev.stateful != self.dev_stateful.isChecked():
            dev.stateful = self.dev_stateful.isChecked()
            changed = True
        if changed:
            self._emit(f"Updated policy options of {dev.name}")

    def _apply_device_notes(self) -> None:
        dev = self._device()
        if self._loading or dev is None:
            return
        notes = self.dev_notes.toPlainText().strip()
        if notes != dev.notes:
            dev.notes = notes
            self._emit(f"Updated notes of {dev.name}")

    # ---------------------------------------------------------- interfaces

    @staticmethod
    def _iface_summary(iface: Interface) -> str:
        if iface.mode == "routed":
            desc = iface.cidr() or "no IP"
        elif iface.mode == "access":
            desc = f"access · VLAN {iface.vlan}" if iface.vlan else "access · no VLAN"
        else:
            desc = "trunk · " + (format_vlan_list(iface.trunk_vlans) or "no VLANs")
        if iface.description:
            desc += f" · {iface.description}"
        if not iface.enabled:
            desc += " · disabled"
        return f"{iface.name}    {desc}"

    def _populate_iface_list(self, select_name: str | None) -> None:
        dev = self._device()
        if dev is None:
            return
        self.iface_list.blockSignals(True)
        self.iface_list.clear()
        target_row = -1
        for idx, iface in enumerate(dev.interfaces):
            item = QListWidgetItem(self._iface_summary(iface))
            item.setData(Qt.ItemDataRole.UserRole, iface.name)
            self.iface_list.addItem(item)
            if iface.name == select_name:
                target_row = idx
        if target_row < 0 and dev.interfaces:
            target_row = 0
        if target_row >= 0:
            self.iface_list.setCurrentRow(target_row)
            self._iface_name = str(self.iface_list.item(target_row).data(Qt.ItemDataRole.UserRole))
        else:
            self._iface_name = None
        self.iface_list.blockSignals(False)

    def _update_iface_item(self) -> None:
        dev = self._device()
        if dev is None or not self._iface_name:
            return
        for r in range(self.iface_list.count()):
            if self.iface_list.item(r).data(Qt.ItemDataRole.UserRole) == self._iface_name:
                iface = dev.iface(self._iface_name)
                if iface is not None:
                    self.iface_list.item(r).setText(self._iface_summary(iface))
                return

    def _on_iface_selected(self, row: int) -> None:
        if self._loading:
            return
        item = self.iface_list.item(row) if row >= 0 else None
        self._iface_name = str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        self._load_iface_form()

    def _selected_iface(self) -> Interface | None:
        dev = self._device()
        if dev is None or not self._iface_name:
            return None
        return dev.iface(self._iface_name)

    def _apply_iface_mode_visibility(self, iface: Interface | None) -> None:
        dev = self._device()
        if iface is None or dev is None:
            return
        if dev.kind == "switch":
            self.if_trunk_widget.setVisible(iface.mode == "trunk")
            self.if_vlan_label.setText("Native VLAN" if iface.mode == "trunk" else "Access VLAN")
        elif dev.kind == "ids":
            self.if_trunk_widget.setVisible(False)
            self.if_vlan_label.setText("Monitored VLAN")

    def _load_iface_form(self) -> None:
        dev = self._device()
        iface = self._selected_iface()
        self.iface_form.setVisible(iface is not None and dev is not None)
        if iface is None or dev is None:
            return
        self._loading = True
        try:
            self.if_name.setText(iface.name)
            self.if_desc.setText(iface.description)
            self.if_enabled.setChecked(iface.enabled)
            _set_error(self.if_error, "")
            if dev.kind == "switch":
                self.if_l3_widget.setVisible(False)
                self.if_sw_widget.setVisible(True)
                self.if_mode_label.setVisible(True)
                self.if_mode.setVisible(True)
                self.if_mode.setCurrentIndex(max(0, self.if_mode.findData(iface.mode)))
                self.if_vlan.setValue(iface.vlan if iface.vlan else 1)
                self.if_trunk.setText(format_vlan_list(iface.trunk_vlans))
                self._apply_iface_mode_visibility(iface)
            elif dev.kind == "ids":
                self.if_l3_widget.setVisible(False)
                self.if_sw_widget.setVisible(True)
                self.if_mode_label.setVisible(False)
                self.if_mode.setVisible(False)
                self.if_vlan.setValue(iface.vlan if iface.vlan else 1)
                self._apply_iface_mode_visibility(iface)
            elif dev.kind in ("segment", "access_point"):
                self.if_l3_widget.setVisible(False)
                self.if_sw_widget.setVisible(False)
            else:
                self.if_l3_widget.setVisible(True)
                self.if_sw_widget.setVisible(False)
                self.if_ip.setText(iface.ip)
                self.if_prefix.setValue(iface.prefix)
        finally:
            self._loading = False

    def _commit_iface(self, description: str) -> None:
        _set_error(self.if_error, "")
        self._update_iface_item()
        self._emit(description)

    def _apply_iface_name(self) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if self._loading or dev is None or iface is None:
            return
        new = self.if_name.text().strip()
        if not new:
            _set_error(self.if_error, "Interface name must not be empty.")
            self.if_name.setText(iface.name)
            return
        if any(i is not iface and i.name == new for i in dev.interfaces):
            _set_error(self.if_error, f"Interface '{new}' already exists on {dev.name}.")
            self.if_name.setText(iface.name)
            return
        if new != iface.name:
            if self.project.links_on_iface(dev.id, iface.name):
                _set_error(self.if_error, "This interface is used by a link. Delete the link before renaming it.")
                self.if_name.setText(iface.name)
                return
            old = iface.name
            iface.name = new
            self._iface_name = new
            for svc in dev.services:
                if svc.bound_to == old:
                    svc.bound_to = new
            self._loading = True
            self._populate_iface_list(new)
            self._loading = False
            self._update_iface_item()
            self._emit(f"Renamed interface {old} to {new} on {dev.name}")

    def _apply_iface_l3(self, *_args) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if self._loading or dev is None or iface is None or iface.mode != "routed":
            return
        ip = self.if_ip.text().strip()
        prefix = int(self.if_prefix.value())
        if not ip:
            _set_error(self.if_error, "Enter an IPv4 address (for example 10.0.0.10).")
            return
        if not valid_ipv4(ip):
            _set_error(self.if_error, f"'{ip}' is not a valid IPv4 address.")
            return
        iface.ip = ip
        iface.prefix = prefix
        self._commit_iface(f"Configured {dev.name}:{iface.name} as {iface.cidr()}")

    def _apply_iface_mode(self, *_args) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if self._loading or dev is None or iface is None or dev.kind != "switch":
            return
        mode = str(self.if_mode.currentData() or "access")
        if mode == iface.mode:
            self._apply_iface_mode_visibility(iface)
            return
        iface.mode = mode
        if iface.vlan is None:
            iface.vlan = 1
        if mode == "trunk" and not iface.trunk_vlans:
            iface.trunk_vlans = [iface.vlan]
        if mode == "access":
            iface.trunk_vlans = []
        self._apply_iface_mode_visibility(iface)
        self._loading = True
        self.if_trunk.setText(format_vlan_list(iface.trunk_vlans))
        self._loading = False
        self._commit_iface(f"Set {dev.name}:{iface.name} to {mode} mode")

    def _apply_iface_vlan(self, *_args) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if self._loading or dev is None or iface is None:
            return
        vlan = int(self.if_vlan.value())
        if iface.mode == "routed":
            return
        if iface.mode == "access" and dev.kind == "switch" and iface.vlan is not None and iface.vlan not in iface.trunk_vlans:
            # Access port: VLAN field is the access VLAN.
            pass
        if iface.vlan != vlan:
            iface.vlan = vlan
            if iface.mode == "trunk" and vlan not in iface.trunk_vlans and dev.kind == "switch":
                # Native VLAN does not have to be tagged; keep it separate from trunk_vlans.
                pass
            self._commit_iface(f"Set VLAN {vlan} on {dev.name}:{iface.name}")

    def _apply_iface_trunk(self) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if self._loading or dev is None or iface is None or iface.mode != "trunk":
            return
        try:
            vlans = parse_vlan_list(self.if_trunk.text())
        except ValueError as exc:
            _set_error(self.if_error, f"Invalid VLAN list: {exc}. Example: 10, 20, 30-32")
            return
        if not vlans:
            _set_error(self.if_error, "Enter at least one VLAN for a trunk port. Example: 10, 20")
            return
        iface.trunk_vlans = vlans
        self._commit_iface(f"Set trunk VLANs on {dev.name}:{iface.name}")

    def _apply_iface_desc(self) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if self._loading or dev is None or iface is None:
            return
        desc = self.if_desc.text().strip()
        if desc != iface.description:
            iface.description = desc
            self._commit_iface(f"Updated interface description on {dev.name}:{iface.name}")

    def _apply_iface_enabled(self, checked: bool) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if self._loading or dev is None or iface is None:
            return
        if iface.enabled != checked:
            iface.enabled = checked
            self._commit_iface(f"{'Enabled' if checked else 'Disabled'} {dev.name}:{iface.name}")

    def _add_iface(self) -> None:
        dev = self._device()
        if dev is None or self.project is None:
            return
        name = self.project.next_iface_name(dev)
        if dev.kind == "switch":
            iface = Interface(name=name, mode="access", vlan=1)
        elif dev.kind == "ids":
            iface = Interface(name=name, mode="access", vlan=1)
        elif dev.kind in ("segment", "access_point"):
            iface = Interface(name=name, mode="access", vlan=1)
        else:
            iface = Interface(name=name, mode="routed")
        dev.interfaces.append(iface)
        self._iface_name = name
        self._loading = True
        self._populate_iface_list(name)
        self._loading = False
        self._load_iface_form()
        self._update_iface_item()
        self._emit(f"Added interface {name} to {dev.name}")

    def _remove_iface(self) -> None:
        dev = self._device()
        iface = self._selected_iface()
        if dev is None or iface is None or self.project is None:
            return
        if self.project.links_on_iface(dev.id, iface.name):
            _set_error(self.if_error, "This interface is used by a link. Delete the link first (select it and press Delete).")
            return
        bound = [s.label for s in dev.services if s.bound_to == iface.name]
        if bound:
            _set_error(self.if_error, f"Service(s) {', '.join(bound)} are bound to this interface. Rebind them first.")
            return
        used_by_nat = [r.name for r in dev.nat_rules if r.interface == iface.name]
        if used_by_nat:
            _set_error(self.if_error, f"NAT rule(s) {', '.join(used_by_nat)} use this interface. Change them first.")
            return
        dev.interfaces = [i for i in dev.interfaces if i is not iface]
        self._iface_name = dev.interfaces[0].name if dev.interfaces else None
        self._loading = True
        self._populate_iface_list(self._iface_name)
        self._loading = False
        self._load_iface_form()
        self._emit(f"Removed interface {iface.name} from {dev.name}")

    # ---------------------------------------------------------- services

    @staticmethod
    def _svc_summary(svc: Service) -> str:
        text = f"{svc.label}/{svc.port} {svc.protocol} · {svc.exposure}"
        if svc.auth != "strong":
            text += f" · auth {svc.auth}"
        if svc.cleartext:
            text += " · cleartext"
        if not svc.enabled:
            text += " · disabled"
        return text

    def _populate_svc_list(self) -> None:
        dev = self._device()
        if dev is None:
            return
        self.svc_list.blockSignals(True)
        self.svc_list.clear()
        target = -1
        for idx, svc in enumerate(dev.services):
            item = QListWidgetItem(self._svc_summary(svc))
            item.setData(Qt.ItemDataRole.UserRole, svc.id)
            self.svc_list.addItem(item)
            if svc.id == self._svc_id:
                target = idx
        if target < 0 and dev.services:
            target = 0
        if target >= 0:
            self.svc_list.setCurrentRow(target)
            self._svc_id = str(self.svc_list.item(target).data(Qt.ItemDataRole.UserRole))
        else:
            self._svc_id = None
        self.svc_list.blockSignals(False)

    def _selected_svc(self) -> Service | None:
        dev = self._device()
        if dev is None or not self._svc_id:
            return None
        for s in dev.services:
            if s.id == self._svc_id:
                return s
        return None

    def _update_svc_item(self) -> None:
        svc = self._selected_svc()
        if svc is None:
            return
        for r in range(self.svc_list.count()):
            if self.svc_list.item(r).data(Qt.ItemDataRole.UserRole) == svc.id:
                self.svc_list.item(r).setText(self._svc_summary(svc))
                return

    def _on_svc_selected(self, row: int) -> None:
        if self._loading:
            return
        item = self.svc_list.item(row) if row >= 0 else None
        self._svc_id = str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        self._load_svc_form()

    def _load_svc_form(self) -> None:
        dev = self._device()
        svc = self._selected_svc()
        self.svc_form.setVisible(svc is not None and dev is not None)
        if svc is None or dev is None:
            return
        self._loading = True
        try:
            if self.svc_type.findData(svc.name) < 0:
                self.svc_type.addItem(f"{svc.name.upper()}  (custom)", svc.name)
            self.svc_type.setCurrentIndex(self.svc_type.findData(svc.name))
            self.svc_port.setValue(max(1, min(65535, int(svc.port))))
            self.svc_proto.setCurrentIndex(max(0, self.svc_proto.findData(svc.protocol)))
            self.svc_exposure.setCurrentIndex(max(0, self.svc_exposure.findData(svc.exposure)))
            self.svc_auth.setCurrentIndex(max(0, self.svc_auth.findData(svc.auth)))
            self.svc_encrypted.setChecked(not svc.cleartext)
            self.svc_bound.clear()
            self.svc_bound.addItem("Any interface", "")
            for iface in dev.interfaces:
                self.svc_bound.addItem(iface.name, iface.name)
            _select_combo(self.svc_bound, svc.bound_to)
            self.svc_enabled.setChecked(svc.enabled)
            self.svc_desc.setText(svc.description)
            _set_error(self.svc_error, "")
        finally:
            self._loading = False

    def _commit_svc(self, description: str) -> None:
        _set_error(self.svc_error, "")
        self._update_svc_item()
        self._emit(description)

    def _apply_svc_type(self, *_args) -> None:
        dev = self._device()
        svc = self._selected_svc()
        if self._loading or dev is None or svc is None:
            return
        key = str(self.svc_type.currentData() or "")
        info = SERVICE_CATALOG.get(key)
        if info is None:
            return
        svc.name = key
        svc.port = int(info["port"])
        svc.protocol = str(info["protocol"])
        svc.encrypted = not bool(info["cleartext"])
        self._loading = True
        self.svc_port.setValue(svc.port)
        self.svc_proto.setCurrentIndex(max(0, self.svc_proto.findData(svc.protocol)))
        self.svc_encrypted.setChecked(not svc.cleartext)
        self._loading = False
        self._commit_svc(f"Changed service type on {dev.name} to {svc.label}")

    def _apply_svc_fields(self, *_args) -> None:
        dev = self._device()
        svc = self._selected_svc()
        if self._loading or dev is None or svc is None:
            return
        if svc.bound_to and dev.iface(svc.bound_to) is None:
            self.svc_bound.setCurrentIndex(0)
        svc.port = int(self.svc_port.value())
        svc.protocol = str(self.svc_proto.currentData() or "tcp")
        svc.exposure = str(self.svc_exposure.currentData() or "internal")
        svc.auth = str(self.svc_auth.currentData() or "strong")
        svc.encrypted = self.svc_encrypted.isChecked()
        svc.bound_to = str(self.svc_bound.currentData() or "")
        svc.enabled = self.svc_enabled.isChecked()
        svc.description = self.svc_desc.text().strip()
        self._commit_svc(f"Updated service {svc.label}/{svc.port} on {dev.name}")

    def _add_service(self) -> None:
        dev = self._device()
        if dev is None:
            return
        svc = Service(name="https", port=443, protocol="tcp", exposure="internal", encrypted=True, auth="strong")
        dev.services.append(svc)
        self._svc_id = svc.id
        self._loading = True
        self._populate_svc_list()
        self._loading = False
        self._load_svc_form()
        self._update_svc_item()
        self._emit(f"Added HTTPS service to {dev.name}")

    def _remove_service(self) -> None:
        dev = self._device()
        svc = self._selected_svc()
        if dev is None or svc is None:
            return
        dev.services = [s for s in dev.services if s.id != svc.id]
        self._svc_id = dev.services[0].id if dev.services else None
        self._loading = True
        self._populate_svc_list()
        self._loading = False
        self._load_svc_form()
        self._emit(f"Removed service {svc.label}/{svc.port} from {dev.name}")

    # ---------------------------------------------------------- static routes

    def _populate_route_list(self) -> None:
        dev = self._device()
        if dev is None:
            return
        self.route_list.blockSignals(True)
        self.route_list.clear()
        target = -1
        for idx, route in enumerate(dev.routes):
            item = QListWidgetItem(f"{route.destination}  via {route.interface or '—'}"
                                   + (f"  · {route.description}" if route.description else ""))
            item.setData(Qt.ItemDataRole.UserRole, idx)
            self.route_list.addItem(item)
            if idx == self._route_index:
                target = idx
        if target < 0 and dev.routes:
            target = 0
        if target >= 0:
            self.route_list.setCurrentRow(target)
            self._route_index = int(self.route_list.item(target).data(Qt.ItemDataRole.UserRole))
        else:
            self._route_index = None
        self.route_list.blockSignals(False)

    def _selected_route(self) -> StaticRoute | None:
        dev = self._device()
        if dev is None or self._route_index is None or not (0 <= self._route_index < len(dev.routes)):
            return None
        return dev.routes[self._route_index]

    def _on_route_selected(self, row: int) -> None:
        if self._loading:
            return
        item = self.route_list.item(row) if row >= 0 else None
        self._route_index = int(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        self._load_route_form()

    def _load_route_form(self) -> None:
        dev = self._device()
        route = self._selected_route()
        self.route_form.setVisible(route is not None and dev is not None)
        if route is None or dev is None:
            return
        self._loading = True
        try:
            self.route_dest.setText(route.destination)
            self.route_iface.clear()
            for iface in dev.interfaces:
                suffix = "  (routed)" if iface.mode == "routed" else ""
                self.route_iface.addItem(iface.name + suffix, iface.name)
            if not dev.interfaces:
                self.route_iface.addItem("(no interface)", "")
            _select_combo(self.route_iface, route.interface)
            self.route_desc.setText(route.description)
            _set_error(self.route_error, "")
        finally:
            self._loading = False

    def _update_route_item(self) -> None:
        route = self._selected_route()
        if route is None or self._route_index is None:
            return
        for r in range(self.route_list.count()):
            if self.route_list.item(r).data(Qt.ItemDataRole.UserRole) == self._route_index:
                self.route_list.item(r).setText(
                    f"{route.destination}  via {route.interface or '—'}"
                    + (f"  · {route.description}" if route.description else "")
                )
                return

    def _apply_route(self, *_args) -> None:
        dev = self._device()
        route = self._selected_route()
        if self._loading or dev is None or route is None:
            return
        dest = self.route_dest.text().strip()
        iface_name = str(self.route_iface.currentData() or "")
        if parse_network(dest) is None:
            _set_error(self.route_error, f"'{dest}' is not a valid IPv4 network. Example: 0.0.0.0/0 or 10.10.0.0/16")
            return
        if not iface_name:
            _set_error(self.route_error, "Choose an egress interface for the route.")
            return
        iface = dev.iface(iface_name)
        if iface is None or iface.mode != "routed":
            _set_error(self.route_error, f"Interface '{iface_name}' is not a routed interface.")
            return
        route.destination = str(parse_network(dest))
        route.interface = iface_name
        route.description = self.route_desc.text().strip()
        _set_error(self.route_error, "")
        self._update_route_item()
        self._emit(f"Updated static route {route.destination} on {dev.name}")

    def _add_route(self) -> None:
        dev = self._device()
        if dev is None:
            return
        routed = [i for i in dev.interfaces if i.mode == "routed" and i.enabled]
        if not routed:
            _set_error(self.route_error, "Add a routed interface before adding a static route.")
            return
        route = StaticRoute(destination="0.0.0.0/0", interface=routed[0].name, description="")
        dev.routes.append(route)
        self._route_index = len(dev.routes) - 1
        self._loading = True
        self._populate_route_list()
        self._loading = False
        self._load_route_form()
        self._emit(f"Added static route on {dev.name}")

    def _remove_route(self) -> None:
        dev = self._device()
        route = self._selected_route()
        if dev is None or route is None or self._route_index is None:
            return
        del dev.routes[self._route_index]
        self._route_index = 0 if dev.routes else None
        self._loading = True
        self._populate_route_list()
        self._loading = False
        self._load_route_form()
        self._emit(f"Removed static route from {dev.name}")

    # ---------------------------------------------------------- rules

    @staticmethod
    def _rule_summary(rule: FirewallRule, pos: int) -> str:
        svcs = ", ".join(rule.services) if rule.services else "any"
        state = "" if rule.enabled else "  ·  disabled"
        log = "" if rule.logging else "  ·  no log"
        return f"{pos}.  {rule.name}  ·  {rule.action.upper()}  ·  {svcs}{log}{state}"

    def _populate_rule_list(self) -> None:
        dev = self._device()
        if dev is None:
            return
        self.rule_list.blockSignals(True)
        self.rule_list.clear()
        target = -1
        for idx, rule in enumerate(dev.rules):
            item = QListWidgetItem(self._rule_summary(rule, idx + 1))
            item.setData(Qt.ItemDataRole.UserRole, rule.id)
            self.rule_list.addItem(item)
            if rule.id == self._rule_id:
                target = idx
        if target < 0 and dev.rules:
            target = 0
        if target >= 0:
            self.rule_list.setCurrentRow(target)
            self._rule_id = str(self.rule_list.item(target).data(Qt.ItemDataRole.UserRole))
        else:
            self._rule_id = None
        self.rule_list.blockSignals(False)

    def _selected_rule(self) -> FirewallRule | None:
        dev = self._device()
        if dev is None or not self._rule_id:
            return None
        return dev.rule(self._rule_id)

    def _on_rule_selected(self, row: int) -> None:
        if self._loading:
            return
        item = self.rule_list.item(row) if row >= 0 else None
        self._rule_id = str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        self._load_rule_form()

    def _load_rule_form(self) -> None:
        dev = self._device()
        rule = self._selected_rule()
        self.rule_form.setVisible(rule is not None and dev is not None)
        if rule is None or dev is None or self.project is None:
            return
        self._loading = True
        try:
            self.rule_enabled.setChecked(rule.enabled)
            self.rule_name.setText(rule.name)
            self.rule_action.setCurrentIndex(max(0, self.rule_action.findData(rule.action)))
            self.rule_logging.setChecked(rule.logging)
            self.rule_protocol.setCurrentIndex(max(0, self.rule_protocol.findData(rule.protocol)))
            self.rule_src_zones.set_items([(z.id, z.name) for z in self.project.zones], rule.src_zones)
            self.rule_dst_zones.set_items([(z.id, z.name) for z in self.project.zones], rule.dst_zones)
            self.rule_services.set_items(
                [(key, SERVICE_CATALOG[key]["label"]) for key in sorted(SERVICE_CATALOG, key=lambda k: SERVICE_CATALOG[k]["label"])],
                rule.services,
            )
            self.rule_src_cidrs.setText(", ".join(rule.src_cidrs))
            self.rule_dst_cidrs.setText(", ".join(rule.dst_cidrs))
            self.rule_desc.setText(rule.description)
            _set_error(self.rule_error, "")
        finally:
            self._loading = False

    def _update_rule_items(self) -> None:
        dev = self._device()
        if dev is None:
            return
        for r in range(self.rule_list.count()):
            rid = self.rule_list.item(r).data(Qt.ItemDataRole.UserRole)
            rule = dev.rule(str(rid))
            if rule is not None:
                self.rule_list.item(r).setText(self._rule_summary(rule, r + 1))

    def _apply_rule_fields(self, *_args) -> None:
        dev = self._device()
        rule = self._selected_rule()
        if self._loading or dev is None or rule is None:
            return
        name = self.rule_name.text().strip()
        if not name:
            _set_error(self.rule_error, "Rule name must not be empty.")
            return
        _set_error(self.rule_error, "")
        rule.enabled = self.rule_enabled.isChecked()
        rule.name = name
        rule.action = str(self.rule_action.currentData() or "allow")
        rule.logging = self.rule_logging.isChecked()
        rule.protocol = str(self.rule_protocol.currentData() or "any")
        rule.description = self.rule_desc.text().strip()
        self._update_rule_items()
        self._emit(f"Updated rule '{rule.name}' on {dev.name}")

    def _apply_rule_combos(self) -> None:
        rule = self._selected_rule()
        if self._loading or rule is None:
            return
        rule.src_zones = self.rule_src_zones.values()
        rule.dst_zones = self.rule_dst_zones.values()
        rule.services = self.rule_services.values()
        self._update_rule_items()
        self._emit(f"Updated rule '{rule.name}' match fields")

    def _apply_rule_cidrs(self) -> None:
        dev = self._device()
        rule = self._selected_rule()
        if self._loading or dev is None or rule is None:
            return

        def parse_list(text: str, label: str) -> list[str] | None:
            out: list[str] = []
            for chunk in text.replace(";", ",").split(","):
                part = chunk.strip()
                if not part:
                    continue
                net = parse_network(part)
                if net is None:
                    _set_error(self.rule_error, f"Invalid {label} network '{part}'. Example: 10.10.10.0/24 or 10.10.10.10/32")
                    return None
                out.append(str(net))
            return out

        src = parse_list(self.rule_src_cidrs.text(), "source")
        if src is None:
            return
        dst = parse_list(self.rule_dst_cidrs.text(), "destination")
        if dst is None:
            return
        _set_error(self.rule_error, "")
        rule.src_cidrs = src
        rule.dst_cidrs = dst
        self._loading = True
        self.rule_src_cidrs.setText(", ".join(src))
        self.rule_dst_cidrs.setText(", ".join(dst))
        self._loading = False
        self._update_rule_items()
        self._emit(f"Updated networks of rule '{rule.name}' on {dev.name}")

    def _add_rule(self) -> None:
        dev = self._device()
        if dev is None:
            return
        n = len(dev.rules) + 1
        names = {r.name for r in dev.rules}
        while f"Rule {n}" in names:
            n += 1
        rule = FirewallRule(name=f"Rule {n}", action="allow", services=["https"], logging=True)
        dev.rules.append(rule)
        self._rule_id = rule.id
        self._loading = True
        self._populate_rule_list()
        self._loading = False
        self._load_rule_form()
        self._emit(f"Added rule '{rule.name}' to {dev.name}")

    def _remove_rule(self) -> None:
        dev = self._device()
        rule = self._selected_rule()
        if dev is None or rule is None:
            return
        dev.rules = [r for r in dev.rules if r.id != rule.id]
        self._rule_id = dev.rules[0].id if dev.rules else None
        self._loading = True
        self._populate_rule_list()
        self._loading = False
        self._load_rule_form()
        self._emit(f"Removed rule '{rule.name}' from {dev.name}")

    def _move_rule(self, direction: int) -> None:
        dev = self._device()
        rule = self._selected_rule()
        if dev is None or rule is None:
            return
        idx = next((i for i, r in enumerate(dev.rules) if r.id == rule.id), -1)
        new_idx = idx + direction
        if idx < 0 or not (0 <= new_idx < len(dev.rules)):
            return
        dev.rules[idx], dev.rules[new_idx] = dev.rules[new_idx], dev.rules[idx]
        self._rule_id = rule.id
        self._loading = True
        self._populate_rule_list()
        self._loading = False
        self._load_rule_form()
        self._emit(f"Reordered rules on {dev.name}")

    # ---------------------------------------------------------------- NAT rules

    @staticmethod
    def _nat_summary(rule: NatRule) -> str:
        match = rule.match or "any"
        target = rule.translate_to or ("egress IP" if rule.kind == "snat" else "?")
        state = "" if rule.enabled else "  (disabled)"
        iface = f" via {rule.interface}" if rule.interface else ""
        return f"{rule.kind.upper()}  {rule.name}: {match} → {target}{iface}{state}"

    def _selected_nat(self) -> NatRule | None:
        dev = self._device()
        if dev is None or not self._nat_id:
            return None
        return next((r for r in dev.nat_rules if r.id == self._nat_id), None)

    def _populate_nat_list(self) -> None:
        dev = self._device()
        if dev is None:
            return
        self.nat_list.blockSignals(True)
        self.nat_list.clear()
        target = -1
        for idx, rule in enumerate(dev.nat_rules):
            item = QListWidgetItem(self._nat_summary(rule))
            item.setData(Qt.ItemDataRole.UserRole, rule.id)
            self.nat_list.addItem(item)
            if rule.id == self._nat_id:
                target = idx
        if target < 0 and dev.nat_rules:
            target = 0
        if target >= 0:
            self.nat_list.setCurrentRow(target)
            self._nat_id = str(self.nat_list.item(target).data(Qt.ItemDataRole.UserRole))
        else:
            self._nat_id = None
        self.nat_list.blockSignals(False)

    def _on_nat_selected(self, row: int) -> None:
        if self._loading:
            return
        item = self.nat_list.item(row) if row >= 0 else None
        self._nat_id = str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else None
        self._load_nat_form()

    def _load_nat_form(self) -> None:
        dev = self._device()
        rule = self._selected_nat()
        self.nat_form.setVisible(rule is not None and dev is not None)
        if rule is None or dev is None:
            return
        self._loading = True
        try:
            self.nat_enabled.setChecked(rule.enabled)
            self.nat_kind.setCurrentIndex(max(0, self.nat_kind.findData(rule.kind)))
            self.nat_name.setText(rule.name)
            self.nat_match.setText(rule.match)
            self.nat_target.setText(rule.translate_to)
            self.nat_iface.clear()
            self.nat_iface.addItem("Any interface", "")
            for iface in dev.interfaces:
                desc = iface.cidr() if iface.mode == "routed" else f"{iface.mode} port"
                self.nat_iface.addItem(f"{iface.name} — {desc}", iface.name)
            idx = self.nat_iface.findData(rule.interface)
            self.nat_iface.setCurrentIndex(idx if idx >= 0 else 0)
            self.nat_desc.setText(rule.description)
            _set_error(self.nat_error, "")
        finally:
            self._loading = False

    def _update_nat_items(self) -> None:
        dev = self._device()
        if dev is None:
            return
        for r in range(self.nat_list.count()):
            nid = self.nat_list.item(r).data(Qt.ItemDataRole.UserRole)
            rule = next((x for x in dev.nat_rules if x.id == str(nid)), None)
            if rule is not None:
                self.nat_list.item(r).setText(self._nat_summary(rule))

    def _apply_nat_fields(self, *_args) -> None:
        dev = self._device()
        rule = self._selected_nat()
        if self._loading or dev is None or rule is None:
            return
        name = self.nat_name.text().strip()
        if not name:
            _set_error(self.nat_error, "NAT rule name must not be empty.")
            return
        kind = str(self.nat_kind.currentData() or "dnat")
        match_text = self.nat_match.text().strip()
        match = ""
        if match_text:
            net = parse_network(match_text)
            if net is None:
                _set_error(self.nat_error, f"Invalid match '{match_text}'. Example: 198.51.100.2 or 10.10.0.0/16")
                return
            if kind == "dnat":
                if net.prefixlen != 32:
                    _set_error(self.nat_error, "DNAT Match must be one published IPv4 address, for example 198.51.100.2")
                    return
                match = str(net.network_address)
            else:
                match = str(net)
        elif kind == "dnat":
            _set_error(self.nat_error, "DNAT needs a published address in Match.")
            return
        target = self.nat_target.text().strip()
        if target and not valid_ipv4(target):
            _set_error(self.nat_error, f"Invalid translate address '{target}'. Example: 10.10.10.10")
            return
        if kind == "dnat" and not target:
            _set_error(self.nat_error, "DNAT needs an internal destination IP in Translate to.")
            return
        _set_error(self.nat_error, "")
        rule.name = name
        rule.kind = kind
        rule.match = match
        rule.translate_to = target
        rule.interface = str(self.nat_iface.currentData() or "")
        rule.enabled = self.nat_enabled.isChecked()
        rule.description = self.nat_desc.text().strip()
        if self.nat_match.text().strip() != match:
            self._loading = True
            self.nat_match.setText(match)
            self._loading = False
        self._update_nat_items()
        self._emit(f"Updated NAT rule '{rule.name}' on {dev.name}")

    def _add_nat(self, kind: str) -> None:
        dev = self._device()
        if dev is None:
            return
        prefix = "DNAT" if kind == "dnat" else "SNAT"
        base = "Publish" if kind == "dnat" else "Hide"
        names = {r.name for r in dev.nat_rules}
        n = sum(1 for r in dev.nat_rules if r.kind == kind) + 1
        while f"{base} {n}" in names:
            n += 1
        rule = NatRule(name=f"{base} {n}", kind=kind)
        dev.nat_rules.append(rule)
        self._nat_id = rule.id
        self._loading = True
        self._populate_nat_list()
        self._loading = False
        self._load_nat_form()
        self._emit(f"Added {prefix} rule '{rule.name}' to {dev.name}")

    def _remove_nat(self) -> None:
        dev = self._device()
        rule = self._selected_nat()
        if dev is None or rule is None:
            return
        dev.nat_rules = [r for r in dev.nat_rules if r.id != rule.id]
        self._nat_id = dev.nat_rules[0].id if dev.nat_rules else None
        self._loading = True
        self._populate_nat_list()
        self._loading = False
        self._load_nat_form()
        self._emit(f"Removed NAT rule '{rule.name}' from {dev.name}")
