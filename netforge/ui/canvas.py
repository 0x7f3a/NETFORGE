"""Interactive network topology canvas (QGraphicsView based)."""
from __future__ import annotations

from PySide6.QtCore import QLineF, QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPainterPathStroker, QPen, QTransform
from PySide6.QtWidgets import (
    QGraphicsItem,
    QGraphicsScene,
    QGraphicsSceneMouseEvent,
    QGraphicsView,
    QStyleOptionGraphicsItem,
    QWidget,
)

from ..core.models import (
    APP_NAME,
    DEVICE_KINDS,
    Device,
    Link,
    Project,
    Zone,
)
from . import theme
from .glyphs import draw_glyph

ITEM_W = 176.0
ITEM_H = 82.0
GRID = 20.0


def _elide(painter: QPainter, text: str, width: float) -> str:
    fm = painter.fontMetrics()
    return fm.elidedText(text, Qt.TextElideMode.ElideRight, int(max(10, width)))


def device_subtitle(project: Project, dev: Device) -> str:
    if dev.kind == "switch":
        vlans: list[int] = []
        for i in dev.interfaces:
            for v in sorted(i.allowed_vlans()):
                if v not in vlans:
                    vlans.append(v)
        port_text = f"{len(dev.interfaces)} port" + ("" if len(dev.interfaces) == 1 else "s")
        if vlans:
            shown = ", ".join(str(v) for v in vlans[:4]) + ("…" if len(vlans) > 4 else "")
            return f"{port_text} · VLAN {shown}"
        return port_text
    if dev.kind == "ids":
        vlans = sorted(i.allowed_vlans() for i in dev.interfaces)
        flat = sorted({v for s in vlans for v in s})
        return f"monitors VLAN {', '.join(str(v) for v in flat)}" if flat else "passive sensor"
    if dev.kind in ("segment", "access_point"):
        return f"{len(dev.interfaces)} ports · unmanaged"
    ips = [i.ip for i in dev.interfaces if i.enabled and i.mode == "routed" and i.ip]
    svcs = [s.label for s in dev.enabled_services()][:2]
    parts = []
    if ips:
        parts.append(ips[0] + (f" +{len(ips) - 1}" if len(ips) > 1 else ""))
    else:
        parts.append("no IP")
    if svcs:
        parts.append(", ".join(svcs) + ("…" if len(dev.enabled_services()) > 2 else ""))
    return " · ".join(parts)


def device_tooltip(project: Project, dev: Device) -> str:
    lines = [f"{dev.name} — {dev.kind_label}", f"Zone: {project.zone_name(dev.zone)} (trust {project.zone_trust(dev.zone)})"]
    if dev.interfaces:
        ifaces = []
        for i in dev.interfaces:
            if i.mode == "routed":
                ifaces.append(f"{i.name} {i.cidr() or 'no IP'}")
            elif i.mode == "access":
                ifaces.append(f"{i.name} access VLAN {i.vlan}")
            else:
                ifaces.append(f"{i.name} trunk {i.trunk_vlans}")
        lines.append("Interfaces: " + "; ".join(ifaces[:6]) + ("…" if len(ifaces) > 6 else ""))
    if dev.services:
        lines.append("Services: " + ", ".join(f"{s.label}/{s.port}" for s in dev.services[:6]))
    if dev.has_policy():
        lines.append(f"Policy: {len(dev.rules)} rule(s), default {dev.default_action}")
    if dev.notes:
        lines.append(dev.notes)
    return "\n".join(lines)


def _clip_to_rect(center: QPointF, toward: QPointF, half_w: float, half_h: float) -> QPointF:
    dx = toward.x() - center.x()
    dy = toward.y() - center.y()
    if abs(dx) < 1e-6 and abs(dy) < 1e-6:
        return QPointF(center)
    tx = half_w / abs(dx) if abs(dx) > 1e-6 else float("inf")
    ty = half_h / abs(dy) if abs(dy) > 1e-6 else float("inf")
    t = min(tx, ty)
    return QPointF(center.x() + dx * t, center.y() + dy * t)


class DeviceItem(QGraphicsItem):
    """A network device on the canvas."""

    def __init__(self, project: Project, device: Device, interactive: bool = True):
        super().__init__()
        self.device_id = device.id
        self._name = device.name
        self._kind = device.kind
        self._glyph = DEVICE_KINDS.get(device.kind, {}).get("glyph", "server")
        self._kind_label = DEVICE_KINDS.get(device.kind, {}).get("label", device.kind.title())
        zone = project.zone(device.zone)
        self._zone_color = QColor(zone.color if zone else theme.ZONE_FALLBACK)
        self._zone_name = project.zone_name(device.zone)
        self._subtitle = device_subtitle(project, device)
        self._tooltip = device_tooltip(project, device)
        self._flagged = False
        self._flag_color = theme.WARN
        self._highlight: str | None = None
        self._hover = False
        self._links: list[LinkItem] = []
        self._interactive = interactive

        flags = QGraphicsItem.GraphicsItemFlag.ItemIsSelectable
        if interactive:
            flags |= QGraphicsItem.GraphicsItemFlag.ItemIsMovable | QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges
        self.setFlags(flags)
        self.setAcceptHoverEvents(True)
        self.setZValue(10)
        self.setPos(device.x, device.y)
        self.setToolTip(self._tooltip)

    # -- geometry ----------------------------------------------------------

    def boundingRect(self) -> QRectF:  # noqa: N802 - Qt API
        return QRectF(-ITEM_W / 2 - 6, -ITEM_H / 2 - 6, ITEM_W + 12, ITEM_H + 12)

    def shape(self) -> QPainterPath:
        path = QPainterPath()
        path.addRoundedRect(QRectF(-ITEM_W / 2, -ITEM_H / 2, ITEM_W, ITEM_H), 6, 6)
        return path

    def attach_link(self, link: "LinkItem") -> None:
        self._links.append(link)

    def itemChange(self, change, value):  # noqa: N802 - Qt API
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for link in self._links:
                link.update_geometry()
        return super().itemChange(change, value)

    def mouseReleaseEvent(self, event):  # noqa: N802 - Qt API
        super().mouseReleaseEvent(event)
        if self._interactive and (self.flags() & QGraphicsItem.GraphicsItemFlag.ItemIsMovable):
            snapped = QPointF(round(self.x() / GRID) * GRID, round(self.y() / GRID) * GRID)
            if snapped != self.pos():
                self.setPos(snapped)
            scene = self.scene()
            if isinstance(scene, TopologyScene):
                scene.deviceMoved.emit(self.device_id, float(self.x()), float(self.y()))

    # -- state -------------------------------------------------------------

    def set_highlight(self, kind: str | None) -> None:
        if kind != self._highlight:
            self._highlight = kind
            self.update()

    def set_flagged(self, flagged: bool, color: str | None = None) -> None:
        self._flagged = flagged
        if color:
            self._flag_color = color
        self.update()

    def set_hover(self, hover: bool) -> None:
        self._hover = hover
        self.update()

    def hoverEnterEvent(self, event):  # noqa: N802 - Qt API
        self.set_hover(True)
        super().hoverEnterEvent(event)

    def hoverLeaveEvent(self, event):  # noqa: N802 - Qt API
        self.set_hover(False)
        super().hoverLeaveEvent(event)

    # -- painting ----------------------------------------------------------

    def paint(self, painter: QPainter, option: QStyleOptionGraphicsItem, widget: QWidget | None = None) -> None:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(-ITEM_W / 2, -ITEM_H / 2, ITEM_W, ITEM_H)
        selected = self.isSelected()

        fill = QColor("#1A1A1E" if self._hover else "#151518")
        border = QColor(theme.BORDER_STRONG)
        width = 1.0
        style = Qt.PenStyle.SolidLine
        glyph_color = QColor("#B79D58")

        if selected:
            border = QColor(theme.GOLD)
            width = 1.6
        if self._hover:
            border = QColor(theme.GOLD_DEEP)
            width = 1.3
        if self._highlight == "focus":
            border = QColor(theme.GOLD)
            width = 1.8
        elif self._highlight == "path":
            border = QColor(theme.GOLD_BRIGHT)
            width = 2.0
            fill = QColor("#1B1913")
            glyph_color = QColor(theme.GOLD_BRIGHT)
        elif self._highlight == "blocked":
            border = QColor(theme.DANGER)
            width = 2.0
            style = Qt.PenStyle.DashLine
            fill = QColor("#1C1414")
            glyph_color = QColor("#E2A39C")

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(fill)
        painter.drawRoundedRect(rect, 5, 5)
        pen = QPen(border, width)
        if style != Qt.PenStyle.SolidLine:
            pen.setStyle(style)
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(rect, 5, 5)

        # Left accent strip in the zone colour.
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._zone_color)
        painter.drawRoundedRect(QRectF(-ITEM_W / 2 + 1.5, -ITEM_H / 2 + 12, 3.0, ITEM_H - 24), 1.5, 1.5)

        # Glyph.
        glyph_rect = QRectF(-ITEM_W / 2 + 14, -ITEM_H / 2 + 11, 22, 22)
        draw_glyph(painter, self._glyph, glyph_rect, glyph_color, 1.65)

        # Kind label (top right).
        painter.setPen(QColor(theme.MUTED))
        painter.setFont(theme.ui_font(9, "demibold", letter_spacing=1.2))
        painter.drawText(QRectF(-ITEM_W / 2 + 42, -ITEM_H / 2 + 13, ITEM_W - 68, 16),
                         int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), self._kind_label.upper())

        # Finding flag.
        if self._flagged:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(self._flag_color))
            painter.drawEllipse(QPointF(ITEM_W / 2 - 13, -ITEM_H / 2 + 17), 3.6, 3.6)

        # Device name.
        painter.setPen(QColor(theme.TEXT))
        painter.setFont(theme.ui_font(13, "demibold"))
        painter.drawText(QRectF(-ITEM_W / 2 + 14, -ITEM_H / 2 + 37, ITEM_W - 26, 19),
                         int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), _elide(painter, self._name, ITEM_W - 26))

        # Subtitle (IP / ports / services).
        painter.setPen(QColor(theme.MUTED))
        painter.setFont(theme.ui_font(10, "regular", mono=True))
        painter.drawText(QRectF(-ITEM_W / 2 + 14, -ITEM_H / 2 + 56, ITEM_W - 26, 15),
                         int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), _elide(painter, self._subtitle, ITEM_W - 28))

        # Zone name with colour dot.
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._zone_color)
        painter.drawEllipse(QPointF(-ITEM_W / 2 + 19.5, ITEM_H / 2 - 9), 2.6, 2.6)
        painter.setPen(QColor(theme.MUTED))
        painter.setFont(theme.ui_font(9))
        painter.drawText(QRectF(-ITEM_W / 2 + 26, ITEM_H / 2 - 17, ITEM_W - 44, 14),
                         int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                         _elide(painter, self._zone_name, ITEM_W - 50))


class LinkItem(QGraphicsItem):
    """A point-to-point link drawn between two device items."""

    def __init__(self, link: Link, item_a: DeviceItem, item_b: DeviceItem, interactive: bool = True):
        super().__init__()
        self.link_id = link.id
        self._a = item_a
        self._b = item_b
        self._a_iface = link.a_iface
        self._b_iface = link.b_iface
        self._label = link.label
        self._enabled = link.enabled
        self._highlight: str | None = None
        self._hover = False
        self._line = QLineF()
        self.setZValue(2)
        flags = QGraphicsItem.GraphicsItemFlag.ItemIsSelectable
        self.setFlags(flags)
        self.setAcceptHoverEvents(True)
        self.setToolTip(
            f"{item_a._name}:{link.a_iface} ↔ {item_b._name}:{link.b_iface}" + (f"\n{link.label}" if link.label else "")
        )
        self.update_geometry()

    def update_geometry(self) -> None:
        self.prepareGeometryChange()
        ca, cb = self._a.pos(), self._b.pos()
        start = _clip_to_rect(ca, cb, ITEM_W / 2 + 2, ITEM_H / 2 + 2)
        end = _clip_to_rect(cb, ca, ITEM_W / 2 + 2, ITEM_H / 2 + 2)
        self._line = QLineF(start, end)
        self.update()

    def boundingRect(self) -> QRectF:  # noqa: N802 - Qt API
        return QRectF(self._line.p1(), self._line.p2()).normalized().adjusted(-60, -24, 60, 24)

    def shape(self) -> QPainterPath:
        path = QPainterPath()
        path.moveTo(self._line.p1())
        path.lineTo(self._line.p2())
        stroker = QPainterPathStroker()
        stroker.setWidth(12)
        return stroker.createStroke(path)

    def set_highlight(self, kind: str | None) -> None:
        if kind != self._highlight:
            self._highlight = kind
            self.update()

    def hoverEnterEvent(self, event):  # noqa: N802 - Qt API
        self._hover = True
        self.update()
        super().hoverEnterEvent(event)

    def hoverLeaveEvent(self, event):  # noqa: N802 - Qt API
        self._hover = False
        self.update()
        super().hoverLeaveEvent(event)

    def paint(self, painter: QPainter, option: QStyleOptionGraphicsItem, widget: QWidget | None = None) -> None:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        line = self._line
        if line.length() < 1:
            return
        color = QColor("#3A3A42")
        width = 1.3
        style = Qt.PenStyle.SolidLine
        if not self._enabled:
            color = QColor("#2C2C31")
            style = Qt.PenStyle.DotLine
        if self._hover:
            color = QColor("#75757D")
            width = 1.8
        if self._highlight == "focus":
            color = QColor(theme.GOLD_DEEP)
            width = 2.0
        elif self._highlight == "path":
            color = QColor(theme.GOLD_BRIGHT)
            width = 2.6
        elif self._highlight == "blocked":
            color = QColor(theme.DANGER)
            width = 2.2
            style = Qt.PenStyle.DashLine
        if self.isSelected():
            color = QColor(theme.GOLD)
            width = 2.2

        pen = QPen(color, width)
        pen.setStyle(style)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        painter.drawLine(line)

        p1, p2 = line.p1(), line.p2()
        dx, dy = p2.x() - p1.x(), p2.y() - p1.y()
        length = max(1.0, (dx * dx + dy * dy) ** 0.5)
        ux, uy = dx / length, dy / length

        # Interface labels near each endpoint.
        painter.setFont(theme.ui_font(8, "regular", mono=True))
        painter.setPen(QColor(theme.GOLD if self._highlight else theme.FAINT))
        off = 30.0 if length > 120 else 16.0
        fm = painter.fontMetrics()
        a_text = self._a_iface
        painter.drawText(QPointF(p1.x() + ux * off, p1.y() + uy * off - 3), a_text)
        b_text = self._b_iface
        bw = fm.horizontalAdvance(b_text)
        painter.drawText(QPointF(p2.x() - ux * off - bw, p2.y() - uy * off + 9), b_text)

        # Link label at the midpoint.
        if self._label:
            mid = line.pointAt(0.5)
            painter.setFont(theme.ui_font(9, "medium"))
            painter.setPen(QColor(theme.GOLD_BRIGHT if self._highlight else theme.MUTED))
            fm2 = painter.fontMetrics()
            tw = fm2.horizontalAdvance(self._label)
            rect = QRectF(mid.x() - tw / 2 - 6, mid.y() - 18, tw + 12, 15)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#0E0E10"))
            painter.drawRoundedRect(rect, 3, 3)
            painter.setPen(QColor(theme.GOLD_BRIGHT if self._highlight else theme.MUTED))
            painter.drawText(rect, int(Qt.AlignmentFlag.AlignCenter), self._label)


class TopologyScene(QGraphicsScene):
    """Scene that renders a Project and emits editing intents."""

    deviceSelected = Signal(str)
    linkSelected = Signal(str)
    selectionCleared = Signal()
    deviceMoved = Signal(str, float, float)
    addRequested = Signal(str, float, float)
    connectRequested = Signal(str, str)
    deleteRequested = Signal(str, str)
    pendingChanged = Signal(object)

    def __init__(self, interactive: bool = True, parent=None):
        super().__init__(parent)
        self.project: Project | None = None
        self.interactive = interactive
        self.device_items: dict[str, DeviceItem] = {}
        self.link_items: dict[str, LinkItem] = {}
        self.mode = "select"
        self.add_kind = ""
        self.pending_device: str | None = None
        self._rebuilding = False
        self.selectionChanged.connect(self._on_selection_changed)

    # -- building ----------------------------------------------------------

    def set_project(self, project: Project) -> None:
        prev = self.selected_ids()
        self.project = project
        self._rebuilding = True
        self.clear()
        self.device_items = {}
        self.link_items = {}
        self.pending_device = None
        for dev in project.devices:
            item = DeviceItem(project, dev, interactive=self.interactive)
            self.addItem(item)
            self.device_items[dev.id] = item
        for ln in project.links:
            a, b = self.device_items.get(ln.a_device), self.device_items.get(ln.b_device)
            if a is None or b is None:
                continue
            li = LinkItem(ln, a, b, interactive=self.interactive)
            self.addItem(li)
            self.link_items[ln.id] = li
            a.attach_link(li)
            b.attach_link(li)
        bounds = self.itemsBoundingRect().adjusted(-360, -280, 360, 280)
        empty = QRectF(-650, -420, 1300, 840)
        self.setSceneRect(bounds.united(empty))
        # Restore the previous selection without emitting selection signals.
        kind, item_id = prev
        if kind == "device" and item_id in self.device_items:
            self.device_items[item_id].setSelected(True)
        elif kind == "link" and item_id in self.link_items:
            self.link_items[item_id].setSelected(True)
        self._rebuilding = False
        self.update()

    # -- selection ---------------------------------------------------------

    def selected_ids(self) -> tuple[str | None, str | None]:
        for item in self.selectedItems():
            if isinstance(item, DeviceItem):
                return "device", item.device_id
            if isinstance(item, LinkItem):
                return "link", item.link_id
        return None, None

    def select_device(self, device_id: str | None) -> None:
        was = self._rebuilding
        self._rebuilding = True
        try:
            self.clearSelection()
            if device_id and device_id in self.device_items:
                self.device_items[device_id].setSelected(True)
        finally:
            self._rebuilding = was

    def select_link(self, link_id: str | None) -> None:
        was = self._rebuilding
        self._rebuilding = True
        try:
            self.clearSelection()
            if link_id and link_id in self.link_items:
                self.link_items[link_id].setSelected(True)
        finally:
            self._rebuilding = was

    def _on_selection_changed(self) -> None:
        if self._rebuilding or self.mode != "select":
            return
        items = self.selectedItems()
        if not items:
            self.selectionCleared.emit()
            return
        item = items[0]
        if isinstance(item, DeviceItem):
            self.deviceSelected.emit(item.device_id)
        elif isinstance(item, LinkItem):
            self.linkSelected.emit(item.link_id)

    # -- interaction modes -------------------------------------------------

    def set_mode(self, mode: str, add_kind: str = "") -> None:
        self.mode = mode
        self.add_kind = add_kind
        self._set_pending(None)
        if self.interactive:
            movable = mode == "select"
            for item in self.device_items.values():
                item.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, movable)
        if mode != "select":
            self.clearSelection()

    def _set_pending(self, device_id: str | None) -> None:
        prev = self.device_items.get(self.pending_device) if self.pending_device else None
        if prev is not None and prev._highlight == "focus":
            prev.set_highlight(None)
        self.pending_device = device_id
        if device_id:
            item = self.device_items.get(device_id)
            if item is not None:
                item.set_highlight("focus")
        self.pendingChanged.emit(device_id)

    def cancel_mode(self) -> None:
        self.set_mode("select")

    def mousePressEvent(self, event: QGraphicsSceneMouseEvent) -> None:
        if self.interactive and event.button() == Qt.MouseButton.LeftButton and self.mode != "select":
            pos = event.scenePos()
            target = self.itemAt(pos, QTransform())
            if self.mode == "add":
                x = round(pos.x() / GRID) * GRID
                y = round(pos.y() / GRID) * GRID
                self.addRequested.emit(self.add_kind, float(x), float(y))
                event.accept()
                return
            if self.mode == "connect":
                if isinstance(target, DeviceItem):
                    if self.pending_device is None:
                        self._set_pending(target.device_id)
                    elif self.pending_device == target.device_id:
                        self._set_pending(None)
                    else:
                        src = self.pending_device
                        self._set_pending(None)
                        self.connectRequested.emit(src, target.device_id)
                event.accept()
                return
            if self.mode == "delete":
                if isinstance(target, DeviceItem):
                    self.deleteRequested.emit("device", target.device_id)
                elif isinstance(target, LinkItem):
                    self.deleteRequested.emit("link", target.link_id)
                event.accept()
                return
        super().mousePressEvent(event)

    # -- highlighting ------------------------------------------------------

    def clear_highlight(self) -> None:
        for item in self.device_items.values():
            item.set_highlight(None)
            item.setOpacity(1.0)
        for li in self.link_items.values():
            li.set_highlight(None)
            li.setOpacity(1.0)

    def highlight_path(self, device_ids, link_ids, blocked_at: str = "", kind: str = "path") -> None:
        dev_set = set(device_ids)
        if blocked_at:
            dev_set.add(blocked_at)
        link_set = set(link_ids)
        for did, item in self.device_items.items():
            if did in dev_set:
                item.set_highlight(kind)
                item.setOpacity(1.0)
            else:
                item.set_highlight(None)
                item.setOpacity(0.28)
        for lid, li in self.link_items.items():
            if lid in link_set:
                li.set_highlight(kind)
                li.setOpacity(1.0)
            else:
                li.set_highlight(None)
                li.setOpacity(0.28)

    def focus_devices(self, device_ids) -> None:
        dev_set = set(device_ids)
        for did, item in self.device_items.items():
            if did in dev_set:
                item.set_highlight("focus")
                item.setOpacity(1.0)
            else:
                item.set_highlight(None)
                item.setOpacity(0.34)
        for li in self.link_items.values():
            both = li._a.device_id in dev_set and li._b.device_id in dev_set
            li.set_highlight("focus" if both else None)
            li.setOpacity(1.0 if both else 0.3)

    def set_device_flag(self, device_id: str, color: str | None) -> None:
        item = self.device_items.get(device_id)
        if item is not None:
            item.set_flagged(color is not None, color)

    def clear_flags(self) -> None:
        for item in self.device_items.values():
            item.set_flagged(False)

    def device_center(self, device_id: str) -> QPointF | None:
        item = self.device_items.get(device_id)
        return item.pos() if item is not None else None

    # -- background --------------------------------------------------------

    def drawBackground(self, painter: QPainter, rect: QRectF) -> None:  # noqa: N802 - Qt API
        painter.fillRect(rect, QColor("#0E0E10"))
        left = int(rect.left()) - (int(rect.left()) % int(GRID))
        top = int(rect.top()) - (int(rect.top()) % int(GRID))
        pen_minor = QPen(QColor("#1D1D21"), 1)
        pen_major = QPen(QColor("#2A2A30"), 1)
        x = left
        while x < rect.right():
            y = top
            major_x = int(round(x / 100.0)) * 100 == x
            while y < rect.bottom():
                major = major_x and int(round(y / 100.0)) * 100 == y
                painter.setPen(pen_major if major else pen_minor)
                painter.drawPoint(QPointF(x, y))
                y += int(GRID)
            x += int(GRID)

    def drawForeground(self, painter: QPainter, rect: QRectF) -> None:  # noqa: N802 - Qt API
        project = self.project
        if project is not None and not project.devices:
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            painter.setPen(QColor(theme.FAINT))
            painter.setFont(theme.ui_font(15, "demibold"))
            painter.drawText(QRectF(-320, -30, 640, 26), int(Qt.AlignmentFlag.AlignCenter),
                             "Empty canvas")
            painter.setPen(QColor(theme.MUTED))
            painter.setFont(theme.ui_font(12))
            painter.drawText(QRectF(-320, 2, 640, 22), int(Qt.AlignmentFlag.AlignCenter),
                             "Pick a device from the palette, then click on the canvas to place it.")
            painter.setPen(QPen(QColor(theme.GOLD), 2))
            painter.drawLine(QPointF(-22, 34), QPointF(22, 34))
            painter.restore()
        if self.mode == "connect" and self.interactive:
            painter.save()
            painter.setPen(QColor(theme.GOLD))
            painter.setFont(theme.ui_font(11, "medium"))
            msg = ("Select the second device to finish the link  ·  right-click or Esc to cancel"
                   if self.pending_device else
                   "Connect tool: select the first device  ·  right-click or Esc to cancel")
            painter.drawText(QRectF(rect.left() + 16, rect.bottom() - 32, rect.width() - 32, 20),
                             int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), msg)
            painter.restore()
        elif self.mode == "add" and self.interactive:
            painter.save()
            painter.setPen(QColor(theme.GOLD))
            painter.setFont(theme.ui_font(11, "medium"))
            label = DEVICE_KINDS.get(self.add_kind, {}).get("label", "Device")
            painter.drawText(QRectF(rect.left() + 16, rect.bottom() - 32, rect.width() - 32, 20),
                             int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                             f"Place: {label}  ·  click on the canvas  ·  right-click or Esc to cancel")
            painter.restore()
        elif self.mode == "delete" and self.interactive:
            painter.save()
            painter.setPen(QColor(theme.DANGER))
            painter.setFont(theme.ui_font(11, "medium"))
            painter.drawText(QRectF(rect.left() + 16, rect.bottom() - 32, rect.width() - 32, 20),
                             int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                             "Delete tool: click a device or a link  ·  right-click or Esc to cancel")
            painter.restore()


class TopologyView(QGraphicsView):
    """Zoomable, pannable view with editing tools."""

    addRequested = Signal(str, float, float)
    connectRequested = Signal(str, str)
    deleteRequested = Signal(str, str)
    deviceMoved = Signal(str, float, float)
    modeChanged = Signal(str)

    MIN_SCALE = 0.2
    MAX_SCALE = 2.4

    def __init__(self, interactive: bool = True, parent: QWidget | None = None):
        super().__init__(parent)
        self.interactive = interactive
        self._scene = TopologyScene(interactive=interactive, parent=self)
        self.setScene(self._scene)
        self.setRenderHints(QPainter.RenderHint.Antialiasing | QPainter.RenderHint.TextAntialiasing)
        self.setViewportUpdateMode(QGraphicsView.ViewportUpdateMode.FullViewportUpdate)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setResizeAnchor(QGraphicsView.ViewportAnchor.AnchorViewCenter)
        self.setDragMode(QGraphicsView.DragMode.NoDrag)
        self.setFrameShape(QGraphicsView.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setBackgroundBrush(QColor("#0E0E10"))
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._panning = False
        self._pan_moved = False
        self._pan_start = QPointF()
        self._mode = "select"
        self._add_kind = ""

        self._scene.addRequested.connect(self.addRequested)
        self._scene.connectRequested.connect(self.connectRequested)
        self._scene.deleteRequested.connect(self.deleteRequested)
        self._scene.deviceMoved.connect(self.deviceMoved)

    @property
    def topo_scene(self) -> TopologyScene:
        return self._scene

    # -- model -------------------------------------------------------------

    def set_project(self, project: Project, *, refit: bool = True) -> None:
        self._scene.set_project(project)
        if refit:
            self.fit_all()
        self.viewport().update()

    def fit_all(self) -> None:
        items = self._scene.itemsBoundingRect()
        if items.isNull() or not self._scene.device_items:
            self.resetTransform()
            self.centerOn(0, 0)
            return
        padded = items.adjusted(-50, -45, 50, 45)
        self.fitInView(padded, Qt.AspectRatioMode.KeepAspectRatio)
        if self.transform().m11() > 1.15:
            self.resetTransform()
            self.centerOn(items.center())
        self.viewport().update()

    def focus_on(self, device_ids, refit: bool = True) -> None:
        pts = [self._scene.device_center(d) for d in device_ids]
        pts = [p for p in pts if p is not None]
        if not pts:
            return
        xs = [p.x() for p in pts]
        ys = [p.y() for p in pts]
        rect = QRectF(min(xs) - ITEM_W, min(ys) - ITEM_H, max(xs) - min(xs) + 2 * ITEM_W, max(ys) - min(ys) + 2 * ITEM_H)
        self.fitInView(rect, Qt.AspectRatioMode.KeepAspectRatio)
        if self.transform().m11() > 1.3:
            self.resetTransform()
        self.centerOn(rect.center())

    # -- tools -------------------------------------------------------------

    @property
    def mode(self) -> str:
        return self._mode

    def set_mode(self, mode: str, add_kind: str = "") -> None:
        if not self.interactive:
            return
        self._mode = mode
        self._add_kind = add_kind
        self._scene.set_mode(mode, add_kind)
        if mode == "select":
            self.viewport().setCursor(Qt.CursorShape.ArrowCursor)
        elif mode == "delete":
            self.viewport().setCursor(Qt.CursorShape.ForbiddenCursor)
        else:
            self.viewport().setCursor(Qt.CursorShape.CrossCursor)
        self.modeChanged.emit(mode)

    # -- zoom --------------------------------------------------------------

    def zoom_by(self, factor: float) -> None:
        current = self.transform().m11()
        target = max(self.MIN_SCALE, min(self.MAX_SCALE, current * factor))
        if abs(target - current) < 1e-6:
            return
        self.scale(target / current, target / current)

    def zoom_reset(self) -> None:
        self.resetTransform()
        self.fit_all()

    def wheelEvent(self, event):  # noqa: N802 - Qt API
        delta = event.angleDelta().y()
        if delta == 0:
            return
        self.zoom_by(1.16 if delta > 0 else 1 / 1.16)
        event.accept()

    # -- mouse -------------------------------------------------------------

    def mousePressEvent(self, event):  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.MiddleButton or (
            event.button() == Qt.MouseButton.LeftButton and self._mode == "select"
            and self._scene.itemAt(self.mapToScene(event.pos()), QTransform()) is None
        ):
            self._panning = True
            self._pan_moved = False
            self._pan_start = event.position()
            self.viewport().setCursor(Qt.CursorShape.ClosedHandCursor)
            if self._mode == "select":
                self._scene.clearSelection()
            event.accept()
            return
        if event.button() == Qt.MouseButton.RightButton:
            if self._mode != "select":
                self.set_mode("select")
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):  # noqa: N802 - Qt API
        if self._panning:
            delta = event.position() - self._pan_start
            if abs(delta.x()) + abs(delta.y()) > 2:
                self._pan_moved = True
            self._pan_start = event.position()
            h = self.horizontalScrollBar()
            v = self.verticalScrollBar()
            h.setValue(h.value() - int(delta.x()))
            v.setValue(v.value() - int(delta.y()))
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):  # noqa: N802 - Qt API
        if self._panning and event.button() in (Qt.MouseButton.MiddleButton, Qt.MouseButton.LeftButton):
            self._panning = False
            if self._mode == "select":
                self.viewport().setCursor(Qt.CursorShape.ArrowCursor)
            if self._mode == "select" and not self._pan_moved:
                self._scene.clearSelection()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event):  # noqa: N802 - Qt API
        key = event.key()
        if key == Qt.Key.Key_Escape:
            if self._mode != "select":
                self.set_mode("select")
            else:
                self._scene.clearSelection()
                self._scene.clear_highlight()
            event.accept()
            return
        if key in (Qt.Key.Key_Delete, Qt.Key.Key_Backspace) and self.interactive and self._mode == "select":
            items = self._scene.selectedItems()
            if items:
                item = items[0]
                if isinstance(item, DeviceItem):
                    self.deleteRequested.emit("device", item.device_id)
                elif isinstance(item, LinkItem):
                    self.deleteRequested.emit("link", item.link_id)
                event.accept()
                return
        if key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
            self.zoom_by(1.15)
            event.accept()
            return
        if key == Qt.Key.Key_Minus:
            self.zoom_by(1 / 1.15)
            event.accept()
            return
        if key == Qt.Key.Key_F:
            self.fit_all()
            event.accept()
            return
        super().keyPressEvent(event)
