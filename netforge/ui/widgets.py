"""Shared widgets for the NETFORGE desktop interface."""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .. import __version__
from . import theme
from .glyphs import draw_glyph, make_icon, make_pixmap

# ---------------------------------------------------------------------------
# Layout and label helpers
# ---------------------------------------------------------------------------


def vbox(margins: tuple[int, int, int, int] = (0, 0, 0, 0), spacing: int = 8) -> QVBoxLayout:
    lay = QVBoxLayout()
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    return lay


def hbox(margins: tuple[int, int, int, int] = (0, 0, 0, 0), spacing: int = 8) -> QHBoxLayout:
    lay = QHBoxLayout()
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    return lay


def make_label(
    text: str = "",
    *,
    object_name: str | None = None,
    muted: bool = False,
    faint: bool = False,
    gold: bool = False,
    wrap: bool = False,
    font: QFont | None = None,
    align=None,
) -> QLabel:
    lbl = QLabel(text)
    if object_name:
        lbl.setObjectName(object_name)
    if muted:
        lbl.setProperty("muted", True)
    if faint:
        lbl.setProperty("faint", True)
    if gold:
        lbl.setProperty("gold", True)
    lbl.setWordWrap(wrap)
    if font is not None:
        lbl.setFont(font)
    if align is not None:
        lbl.setAlignment(align)
    return lbl


def kicker_label(text: str) -> QLabel:
    return make_label(text.upper(), font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True)


def section_label(text: str) -> QLabel:
    return make_label(text.upper(), font=theme.ui_font(10, "demibold", letter_spacing=1.6), muted=True)


def mono_label(text: str = "", size: int = 11, color: str | None = None) -> QLabel:
    lbl = QLabel(text)
    lbl.setFont(theme.ui_font(size, "regular", mono=True))
    lbl.setStyleSheet(f"color: {color or theme.TEXT_SOFT};")
    return lbl


def hline() -> QFrame:
    line = QFrame()
    line.setObjectName("divider")
    line.setFixedHeight(1)
    return line


def clear_layout(layout) -> None:
    """Remove and delete every widget and nested layout from *layout*."""
    while layout.count():
        item = layout.takeAt(0)
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()
        elif item.layout() is not None:
            clear_layout(item.layout())


def scroll_wrap(widget: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setWidget(widget)
    return area


def button(text: str, *, variant: str | None = None, icon: str | None = None, tooltip: str = "",
           checkable: bool = False, object_name: str | None = None) -> QPushButton:
    btn = QPushButton(text)
    if variant:
        btn.setProperty("variant", variant)
    if icon:
        color = theme.GOLD_INK if variant == "primary" else theme.TEXT_SOFT
        btn.setIcon(make_icon(icon, color, 16))
        btn.setIconSize(QSize(15, 15))
    if tooltip:
        btn.setToolTip(tooltip)
    btn.setCheckable(checkable)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if object_name:
        btn.setObjectName(object_name)
    return btn


# ---------------------------------------------------------------------------
# Logo and navigation rail
# ---------------------------------------------------------------------------


class LogoWidget(QWidget):
    """Custom NETFORGE mark: an open ring (ensō) around an angular N.

    It doubles as the navigation toggle.
    """

    clicked = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(40, 40)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Collapse or expand navigation")
        self._hover = False

    def enterEvent(self, event):  # noqa: N802 - Qt API
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event):  # noqa: N802 - Qt API
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event):  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

    def paintEvent(self, event):  # noqa: N802 - Qt API
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#131316"))
        p.drawRoundedRect(QRectF(0, 0, w, h), 8, 8)
        p.setPen(QPen(QColor(theme.GOLD_DEEP if self._hover else theme.BORDER_STRONG), 1))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(0.5, 0.5, w - 1, h - 1), 8, 8)

        cx, cy = w / 2.0, h / 2.0
        r = min(w, h) * 0.31
        ring = QPen(QColor(theme.GOLD_BRIGHT if self._hover else theme.GOLD), 2.2)
        ring.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(ring)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(QRectF(cx - r, cy - r, 2 * r, 2 * r), 118 * 16, 304 * 16)

        a = min(w, h) * 0.165
        n_pen = QPen(QColor(theme.TEXT), 2.3)
        n_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        n_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        p.setPen(n_pen)
        path = QPainterPath(QPointF(cx - a, cy + a))
        path.lineTo(cx - a, cy - a)
        path.lineTo(cx + a, cy + a)
        path.lineTo(cx + a, cy - a)
        p.drawPath(path)
        p.end()


NAV_ITEMS: list[tuple[str, str, str]] = [
    ("overview", "Overview", "overview"),
    ("designer", "Designer", "designer"),
    ("analysis", "Analysis", "analysis"),
    ("simulation", "Simulation", "simulation"),
    ("findings", "Findings", "findings"),
    ("reports", "Reports", "reports"),
    ("settings", "Settings", "settings"),
]


class NavRail(QFrame):
    """Compact navigation rail.  The logo at the top expands or collapses it."""

    navigate = Signal(int)
    expandedChanged = Signal(bool)

    EXPANDED_W = 208
    COLLAPSED_W = 60

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("navRail")
        self._expanded = True
        self.setFixedWidth(self.EXPANDED_W)

        lay = vbox((0, 12, 0, 10), 0)
        self.setLayout(lay)

        logo_row = hbox((10, 0, 10, 14), 8)
        self.logo = LogoWidget()
        self.logo.clicked.connect(self.toggle)
        logo_row.addWidget(self.logo)
        self.brand = make_label("NETFORGE", font=theme.ui_font(11, "demibold", letter_spacing=2.4))
        logo_row.addWidget(self.brand)
        logo_row.addStretch(1)
        lay.addLayout(logo_row)

        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self.buttons: list[QToolButton] = []
        for idx, (key, label, glyph) in enumerate(NAV_ITEMS):
            btn = QToolButton()
            btn.setObjectName("navButton")
            btn.setCheckable(True)
            btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            btn.setIconSize(QSize(18, 18))
            icon = QIcon()
            icon.addPixmap(make_pixmap(glyph, theme.MUTED, 18), QIcon.Mode.Normal, QIcon.State.Off)
            icon.addPixmap(make_pixmap(glyph, theme.GOLD_BRIGHT, 18), QIcon.Mode.Normal, QIcon.State.On)
            btn.setIcon(icon)
            btn.setText("  " + label)
            btn.setToolTip(f"{label}  (Ctrl+{idx + 1})")
            btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, i=idx: self._on_click(i))
            self._group.addButton(btn, idx)
            self.buttons.append(btn)
            lay.addWidget(btn)

        lay.addStretch(1)
        self.version = make_label(f"v{__version__}", faint=True, font=theme.ui_font(10, mono=True),
                                  align=Qt.AlignmentFlag.AlignHCenter)
        lay.addWidget(self.version)
        self.set_current(0)

    @property
    def expanded(self) -> bool:
        return self._expanded

    def _on_click(self, index: int) -> None:
        self.set_current(index)
        self.navigate.emit(index)

    def set_current(self, index: int) -> None:
        for i, btn in enumerate(self.buttons):
            btn.setChecked(i == index)

    def toggle(self) -> None:
        self.set_expanded(not self._expanded)

    def set_expanded(self, expanded: bool) -> None:
        self._expanded = expanded
        self.setFixedWidth(self.EXPANDED_W if expanded else self.COLLAPSED_W)
        for (key, label, glyph), btn in zip(NAV_ITEMS, self.buttons):
            btn.setToolButtonStyle(
                Qt.ToolButtonStyle.ToolButtonTextBesideIcon if expanded else Qt.ToolButtonStyle.ToolButtonIconOnly
            )
            btn.setText("  " + label)
        self.brand.setVisible(expanded)
        self.version.setVisible(expanded)
        self.expandedChanged.emit(expanded)


# ---------------------------------------------------------------------------
# Small display widgets
# ---------------------------------------------------------------------------


class StatusPill(QLabel):
    def __init__(self, text: str = "IDLE", state: str = "idle", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("statusPill")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_state(state, text)

    def set_state(self, state: str, text: str) -> None:
        self.setText(f"●  {text}")
        self.setProperty("state", state)
        theme.repolish(self)


class SeverityBadge(QLabel):
    def __init__(self, severity: str, compact: bool = False, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_severity(severity, compact)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_severity(self, severity: str, compact: bool = False) -> None:
        color = theme.severity_color(severity)
        self.setText(severity.upper())
        pad = "1px 5px" if compact else "2px 8px"
        self.setFont(theme.ui_font(9 if compact else 10, "bold", letter_spacing=1.0))
        self.setStyleSheet(
            f"QLabel {{ color: {color}; background: rgba({int(color[1:3], 16)}, {int(color[3:5], 16)}, "
            f"{int(color[5:7], 16)}, 34); border: 1px solid rgba({int(color[1:3], 16)}, {int(color[3:5], 16)}, "
            f"{int(color[5:7], 16)}, 140); border-radius: 2px; padding: {pad}; }}"
        )


class Chip(QLabel):
    def __init__(self, text: str, color: str = theme.GOLD, parent: QWidget | None = None):
        super().__init__(text, parent)
        self.set_color(color)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_color(self, color: str) -> None:
        r, g, b = int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)
        self.setFont(theme.ui_font(10, "medium"))
        self.setStyleSheet(
            f"QLabel {{ color: {color}; background: rgba({r}, {g}, {b}, 26); border: 1px solid rgba({r}, {g}, {b}, 90); "
            f"border-radius: 2px; padding: 2px 7px; }}"
        )


class StatTile(QFrame):
    def __init__(self, label: str, value: str = "—", sub: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("statTile")
        lay = vbox((13, 10, 13, 11), 1)
        self.setLayout(lay)
        self._label = make_label(label.upper(), font=theme.ui_font(9, "demibold", letter_spacing=1.5), muted=True)
        self._value = make_label(value, font=theme.ui_font(22, "demibold"))
        self._sub = make_label(sub, wrap=True, font=theme.ui_font(11), muted=True)
        lay.addWidget(self._label)
        lay.addWidget(self._value)
        lay.addWidget(self._sub)
        self.setMinimumWidth(120)

    def set(self, value: str, sub: str | None = None) -> None:
        self._value.setText(str(value))
        if sub is not None:
            self._sub.setText(sub)
            self._sub.setVisible(bool(sub))

    def set_label(self, label: str) -> None:
        self._label.setText(label.upper())


class PostureGauge(QWidget):
    """Circular posture gauge (0..100) drawn with a gold arc on charcoal."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._score = 100
        self._grade = "A"
        self._caption = "Posture"
        self.setMinimumSize(148, 148)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.setFixedSize(160, 160)

    def set_value(self, score: int, grade: str, caption: str = "Posture") -> None:
        self._score = max(0, min(100, int(score)))
        self._grade = grade
        self._caption = caption
        self.update()

    def paintEvent(self, event):  # noqa: N802 - Qt API
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect())
        side = min(rect.width(), rect.height())
        cx, cy = rect.center().x(), rect.center().y()
        r = side / 2.0 - 16
        ring_rect = QRectF(cx - r, cy - r, 2 * r, 2 * r)

        bg_pen = QPen(QColor("#26262B"), 9)
        bg_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(bg_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(ring_rect, 225 * 16, -270 * 16)

        color = {
            "A": theme.GOLD,
            "B": theme.GOLD,
            "C": theme.GOLD_DEEP,
            "D": theme.WARN,
            "F": theme.DANGER,
        }.get(self._grade, theme.GOLD)
        fg_pen = QPen(QColor(color), 9)
        fg_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(fg_pen)
        span = -270.0 * self._score / 100.0
        if self._score > 0:
            p.drawArc(ring_rect, 225 * 16, int(span * 16))

        p.setPen(QColor(theme.TEXT))
        p.setFont(theme.ui_font(34, "demibold"))
        p.drawText(QRectF(cx - 60, cy - 34, 120, 40), Qt.AlignmentFlag.AlignCenter, str(self._score))
        p.setPen(QColor(theme.MUTED))
        p.setFont(theme.ui_font(10, "medium", mono=True))
        p.drawText(QRectF(cx - 60, cy + 6, 120, 16), Qt.AlignmentFlag.AlignCenter, "/ 100")
        p.setPen(QColor(color))
        p.setFont(theme.ui_font(10, "bold", letter_spacing=1.8))
        p.drawText(QRectF(cx - 70, cy + 30, 140, 16), Qt.AlignmentFlag.AlignCenter,
                   f"GRADE {self._grade} · {self._caption.upper()}")
        p.end()


class SeverityBar(QWidget):
    """Stacked severity distribution bar."""

    ORDER = ["critical", "high", "medium", "low", "info"]

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._counts: dict[str, int] = {}
        self.setFixedHeight(10)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_counts(self, counts: dict[str, int]) -> None:
        self._counts = dict(counts)
        self.update()

    def paintEvent(self, event):  # noqa: N802 - Qt API
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(0, 0, w, h), 5, 5)
        p.setClipPath(clip)
        p.fillRect(QRectF(0, 0, w, h), QColor("#1F1F23"))
        total = sum(self._counts.get(s, 0) for s in self.ORDER)
        if total <= 0:
            p.end()
            return
        gap = 2.0
        usable = max(0.0, w - gap * (len(self.ORDER) - 1))
        x = 0.0
        for sev in self.ORDER:
            n = self._counts.get(sev, 0)
            if n <= 0:
                continue
            sw = max(4.0, usable * n / total)
            p.fillRect(QRectF(x, 0, sw, h), QColor(theme.severity_color(sev)))
            x += sw + gap
        p.end()


class PageHeader(QWidget):
    """Kicker + title + optional subtitle used at the top of every view."""

    def __init__(self, kicker: str, title: str, subtitle: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        lay = vbox((0, 0, 0, 0), 3)
        self.setLayout(lay)
        self.kicker = kicker_label(kicker)
        self.title = make_label(title, object_name="pageTitle")
        self.subtitle = make_label(subtitle, muted=True, wrap=True, font=theme.ui_font(12))
        lay.addWidget(self.kicker)
        lay.addWidget(self.title)
        if subtitle:
            lay.addWidget(self.subtitle)


class EmptyState(QWidget):
    def __init__(self, glyph: str, title: str, text: str, parent: QWidget | None = None):
        super().__init__(parent)
        lay = vbox((24, 30, 24, 30), 8)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setLayout(lay)
        icon = QLabel()
        icon.setPixmap(make_pixmap(glyph, theme.FAINT, 34))
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(icon)
        t = make_label(title, font=theme.ui_font(15, "demibold"), align=Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(t)
        d = make_label(text, muted=True, wrap=True, font=theme.ui_font(12), align=Qt.AlignmentFlag.AlignCenter)
        d.setMaximumWidth(420)
        lay.addWidget(d, alignment=Qt.AlignmentFlag.AlignCenter)
        self._lay = lay

    def add_widget(self, widget: QWidget) -> None:
        self._lay.addWidget(widget, alignment=Qt.AlignmentFlag.AlignCenter)


class Kicker(QWidget):
    """Small gold uppercase kicker with letter spacing (QSS has no tracking)."""

    def __init__(self, text: str, parent: QWidget | None = None):
        super().__init__(parent)
        lay = vbox((0, 0, 0, 0), 0)
        self.setLayout(lay)
        self.label = kicker_label(text)
        lay.addWidget(self.label)

    def setText(self, text: str) -> None:  # noqa: N802 - mimic QLabel API
        self.label.setText(text.upper())


class GlyphLabel(QWidget):
    """A small painted glyph (used for icons inside custom rows)."""

    def __init__(self, glyph: str, color: str = theme.MUTED, size: int = 18, parent: QWidget | None = None):
        super().__init__(parent)
        self._glyph = glyph
        self._color = color
        self.setFixedSize(size, size)

    def set_glyph(self, glyph: str, color: str | None = None) -> None:
        self._glyph = glyph
        if color:
            self._color = color
        self.update()

    def paintEvent(self, event):  # noqa: N802 - Qt API
        p = QPainter(self)
        draw_glyph(p, self._glyph, QRectF(self.rect()), QColor(self._color))
        p.end()
