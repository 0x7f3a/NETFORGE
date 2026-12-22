"""Network Designer view: palette, topology canvas, canvas toolbar and inspector."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QSplitter,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ...core.models import DEVICE_KINDS
from .. import theme
from ..canvas import TopologyView
from ..glyphs import make_icon
from ..inspector import InspectorPanel
from ..widgets import button, hbox, make_label, section_label, vbox

PALETTE_ORDER = ["router", "switch", "firewall", "server", "workstation", "access_point", "ids", "segment"]


class DesignerView(QWidget):
    def __init__(self, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.controller = controller
        self._mode = "select"
        self._add_kind = ""

        root = vbox((0, 0, 0, 0), 0)
        self.setLayout(root)

        # -- top strip -------------------------------------------------------
        strip = QWidget()
        sl = hbox((20, 12, 20, 10), 12)
        strip.setLayout(sl)
        title_box = vbox((0, 0, 0, 0), 1)
        title_box.addWidget(make_label("NETFORGE / DESIGNER", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        title_box.addWidget(make_label("Network Designer", font=theme.ui_font(18, "demibold")))
        sl.addLayout(title_box)
        sl.addSpacing(10)
        hint = make_label(
            "Place devices from the palette, drag to arrange, and use Connect to link two devices.",
            muted=True, wrap=True, font=theme.ui_font(11),
        )
        hint.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        sl.addWidget(hint, 1)
        self.undo_btn = button("Undo", variant="ghost", tooltip="Undo the last change (Ctrl+Z)")
        self.undo_btn.setEnabled(False)
        self.undo_btn.clicked.connect(lambda: self.controller.undo())
        sl.addWidget(self.undo_btn)
        self.redo_btn = button("Redo", variant="ghost", tooltip="Redo the last undone change (Ctrl+Shift+Z)")
        self.redo_btn.setEnabled(False)
        self.redo_btn.clicked.connect(lambda: self.controller.redo())
        sl.addWidget(self.redo_btn)
        self.zones_btn = button("Zones & VLANs", variant="ghost", icon="layers")
        self.zones_btn.clicked.connect(lambda: self.controller.edit_zones_vlans())
        self.req_btn = button("Requirements", variant="ghost", icon="check")
        self.req_btn.clicked.connect(lambda: self.controller.edit_requirements())
        sl.addWidget(self.zones_btn)
        sl.addWidget(self.req_btn)
        root.addWidget(strip)

        # -- body splitter ---------------------------------------------------
        body = hbox((14, 0, 14, 14), 0)
        root.addLayout(body, 1)
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setHandleWidth(1)
        body.addWidget(self.splitter)

        # Palette -------------------------------------------------------------
        palette = QFrame()
        palette.setObjectName("palette")
        palette.setFixedWidth(178)
        pl = vbox((10, 12, 10, 12), 4)
        palette.setLayout(pl)
        pl.addWidget(section_label("Devices"))
        self._palette_group = QButtonGroup(self)
        self._palette_group.setExclusive(True)
        self._palette_buttons: dict[str, QToolButton] = {}
        for kind in PALETTE_ORDER:
            meta = DEVICE_KINDS[kind]
            btn = QToolButton()
            btn.setObjectName("paletteButton")
            btn.setCheckable(True)
            btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            btn.setIcon(make_icon(meta["glyph"], theme.TEXT_SOFT, 18))
            btn.setIconSize(QSize(18, 18))
            btn.setText("  " + meta["label"])
            btn.setToolTip(f"{meta['label']}: {meta['summary']}\nClick, then click the canvas to place it.")
            btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, k=kind: self._on_palette_clicked(k))
            pl.addWidget(btn)
            self._palette_buttons[kind] = btn
        pl.addSpacing(8)
        pl.addWidget(section_label("Tools"))
        self._tool_buttons: dict[str, QToolButton] = {}
        for mode, label, glyph, tip in [
            ("select", "Select", "target", "Select, drag and configure devices"),
            ("connect", "Connect", "link", "Click two devices to create a link"),
            ("delete", "Delete", "trash", "Click a device or link to delete it"),
        ]:
            btn = QToolButton()
            btn.setObjectName("paletteButton")
            btn.setCheckable(True)
            btn.setChecked(mode == "select")
            btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            btn.setIcon(make_icon(glyph, theme.TEXT_SOFT, 18))
            btn.setIconSize(QSize(18, 18))
            btn.setText("  " + label)
            btn.setToolTip(tip)
            btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, m=mode: self._on_tool_clicked(m))
            pl.addWidget(btn)
            self._tool_buttons[mode] = btn
        pl.addStretch(1)
        tip = make_label(
            "Shortcuts: F fit · +/− zoom · Del delete selection · Esc cancel tool. Right-click cancels the active tool.",
            faint=True, wrap=True, font=theme.ui_font(10),
        )
        pl.addWidget(tip)
        self.splitter.addWidget(palette)

        # Canvas frame --------------------------------------------------------
        canvas_frame = QFrame()
        canvas_frame.setObjectName("canvasFrame")
        cl = vbox((0, 0, 0, 0), 0)
        canvas_frame.setLayout(cl)
        toolbar = QWidget()
        tl = hbox((12, 6, 8, 6), 8)
        toolbar.setLayout(tl)
        self.mode_label = make_label("SELECT", font=theme.ui_font(10, "demibold", letter_spacing=1.6), gold=True)
        tl.addWidget(self.mode_label)
        self.mode_hint = make_label("Drag to arrange · click a device or link to configure", muted=True, font=theme.ui_font(11))
        tl.addWidget(self.mode_hint)
        tl.addStretch(1)
        self.zoom_label = make_label("100%", font=theme.ui_font(10, "regular", mono=True), muted=True)
        self.zoom_label.setFixedWidth(44)
        self.zoom_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        for glyph, tip, cb in [
            ("zoom-out", "Zoom out (−)", lambda: self.canvas.zoom_by(1 / 1.18)),
            ("fit", "Fit topology (F)", lambda: self.canvas.fit_all()),
            ("zoom-in", "Zoom in (+)", lambda: self.canvas.zoom_by(1.18)),
        ]:
            b = QToolButton()
            b.setIcon(make_icon(glyph, theme.MUTED, 16))
            b.setIconSize(QSize(16, 16))
            b.setToolTip(tip)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(cb)
            tb = b
            if glyph == "zoom-out":
                tl.addWidget(b)
                tl.addWidget(self.zoom_label)
            elif glyph == "fit":
                tl.addWidget(b)
            else:
                tl.addWidget(b)
        cl.addWidget(toolbar)
        line = QFrame()
        line.setObjectName("divider")
        line.setFixedHeight(1)
        cl.addWidget(line)

        self.canvas = TopologyView(interactive=True)
        self.canvas.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        cl.addWidget(self.canvas, 1)
        self.splitter.addWidget(canvas_frame)

        # Inspector -----------------------------------------------------------
        self.inspector = InspectorPanel()
        insp_holder = QFrame()
        insp_holder.setObjectName("panel")
        il = vbox((0, 0, 0, 0), 0)
        insp_holder.setLayout(il)
        il.addWidget(self.inspector)
        self.splitter.addWidget(insp_holder)
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)
        self.splitter.setStretchFactor(2, 0)
        self.splitter.setSizes([178, 860, 360])

        self._wire()

    # -- wiring --------------------------------------------------------------

    def _wire(self) -> None:
        c = self.controller
        self.canvas.addRequested.connect(c.add_device)
        self.canvas.connectRequested.connect(c.connect_devices)
        self.canvas.deleteRequested.connect(c.delete_item)
        self.canvas.deviceMoved.connect(c.move_device)
        self.canvas.modeChanged.connect(self._on_mode_changed)
        scene = self.canvas.topo_scene
        scene.deviceSelected.connect(self.inspector.select_device)
        scene.linkSelected.connect(self.inspector.select_link)
        scene.selectionCleared.connect(self.inspector.clear_selection)
        self.inspector.modelChanged.connect(c.on_model_changed)
        self.inspector.deleteDeviceRequested.connect(lambda did: c.delete_item("device", did))
        self.inspector.deleteLinkRequested.connect(lambda lid: c.delete_item("link", lid))
        for btn in (self.zones_btn, self.req_btn):
            pass

    # -- tools ---------------------------------------------------------------

    def _on_palette_clicked(self, kind: str) -> None:
        if self.canvas.mode == "add" and self.canvas._add_kind == kind:
            self.canvas.set_mode("select")
        else:
            self.canvas.set_mode("add", kind)

    def _on_tool_clicked(self, mode: str) -> None:
        if self.canvas.mode == mode and mode != "select":
            self.canvas.set_mode("select")
        else:
            self.canvas.set_mode(mode)

    def _on_mode_changed(self, mode: str) -> None:
        self._mode = mode
        self._add_kind = self.canvas._add_kind if mode == "add" else ""
        for kind, btn in self._palette_buttons.items():
            btn.setChecked(mode == "add" and kind == self._add_kind)
        for m, btn in self._tool_buttons.items():
            btn.setChecked(m == mode)
        if mode == "add":
            label = DEVICE_KINDS.get(self._add_kind, {}).get("label", "Device")
            self.mode_label.setText(f"PLACE {label.upper()}")
            self.mode_hint.setText("Click on the canvas to place it · right-click or Esc to cancel")
        elif mode == "connect":
            self.mode_label.setText("CONNECT")
            self.mode_hint.setText("Click the first device, then the second device")
        elif mode == "delete":
            self.mode_label.setText("DELETE")
            self.mode_hint.setText("Click a device or a link to delete it")
        else:
            self.mode_label.setText("SELECT")
            self.mode_hint.setText("Drag to arrange · click a device or link to configure")
        self._update_zoom_label()

    # -- public API used by the controller -------------------------------------

    def refresh(self, refit: bool = False) -> None:
        if self.controller.project is not None:
            self.canvas.set_project(self.controller.project, refit=refit)
            self._update_zoom_label()

    def update_history(self, undo_desc: str = "", redo_desc: str = "") -> None:
        """Enable or disable the Undo / Redo buttons and show the next action."""
        self.undo_btn.setEnabled(bool(undo_desc))
        self.redo_btn.setEnabled(bool(redo_desc))
        self.undo_btn.setToolTip(f"Undo: {undo_desc} (Ctrl+Z)" if undo_desc else "Nothing to undo (Ctrl+Z)")
        self.redo_btn.setToolTip(f"Redo: {redo_desc} (Ctrl+Shift+Z)" if redo_desc else "Nothing to redo (Ctrl+Shift+Z)")

    def _update_zoom_label(self) -> None:
        pct = int(round(self.canvas.transform().m11() * 100))
        self.zoom_label.setText(f"{pct}%")

    def focus_devices(self, device_ids: list[str]) -> None:
        scene = self.canvas.topo_scene
        if device_ids:
            scene.focus_devices(device_ids)
            self.canvas.focus_on(device_ids)
        else:
            scene.clear_highlight()
        self._update_zoom_label()

    def highlight_path(self, device_ids, link_ids, blocked_at: str = "", kind: str = "path") -> None:
        scene = self.canvas.topo_scene
        scene.highlight_path(device_ids, link_ids, blocked_at=blocked_at, kind=kind)
        focus = list(device_ids)
        if blocked_at:
            focus.append(blocked_at)
        if focus:
            self.canvas.focus_on(focus)
        self._update_zoom_label()

    def clear_highlight(self) -> None:
        self.canvas.topo_scene.clear_highlight()
        self._update_zoom_label()

    def select_device(self, device_id: str) -> None:
        self.canvas.topo_scene.select_device(device_id)
        self.inspector.select_device(device_id)
