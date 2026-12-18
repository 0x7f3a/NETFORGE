"""Custom-painted line glyphs for the NETFORGE interface.

All icons and device symbols are drawn with QPainter in a 24x24 design space.
No external icon files or fonts are needed.
"""
from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap


def _pen(color: QColor, width: float) -> QPen:
    pen = QPen(color, width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    return pen


def _arrow_head(p: QPainter, tip: QPointF, direction: QPointF, size: float = 2.6) -> None:
    d = direction
    length = math.hypot(d.x(), d.y()) or 1.0
    ux, uy = d.x() / length, d.y() / length
    left = QPointF(tip.x() - ux * size - uy * size * 0.8, tip.y() - uy * size + ux * size * 0.8)
    right = QPointF(tip.x() - ux * size + uy * size * 0.8, tip.y() - uy * size - ux * size * 0.8)
    p.drawLine(tip, left)
    p.drawLine(tip, right)


def draw_glyph(p: QPainter, name: str, rect: QRectF, color: QColor, width: float = 1.7) -> None:
    """Draw glyph *name* centred in *rect* with the given colour and stroke width."""
    size = min(rect.width(), rect.height()) * 0.88
    if size <= 0:
        return
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.translate(rect.center().x() - size / 2.0, rect.center().y() - size / 2.0)
    p.scale(size / 24.0, size / 24.0)
    p.setPen(_pen(color, width))
    p.setBrush(Qt.BrushStyle.NoBrush)

    def line(x1, y1, x2, y2):
        p.drawLine(QPointF(x1, y1), QPointF(x2, y2))

    def poly(points, close=False):
        path = QPainterPath(QPointF(*points[0]))
        for pt in points[1:]:
            path.lineTo(QPointF(*pt))
        if close:
            path.closeSubpath()
        p.drawPath(path)

    def dot(x, y, r=1.5, filled=True):
        p.save()
        if filled:
            p.setBrush(p.pen().color())
        p.drawEllipse(QPointF(x, y), r, r)
        p.restore()

    def rrect(x, y, w, h, r=2.0):
        p.drawRoundedRect(QRectF(x, y, w, h), r, r)

    if name == "overview":
        rrect(4, 4, 6.5, 6.5, 1.2)
        rrect(13.5, 4, 6.5, 6.5, 1.2)
        rrect(4, 13.5, 6.5, 6.5, 1.2)
        p.save()
        p.setBrush(color)
        p.drawRoundedRect(QRectF(13.5, 13.5, 6.5, 6.5), 1.2, 1.2)
        p.restore()
    elif name == "designer":
        dot(5.5, 12, 2.4)
        dot(18.5, 5.5, 2.4)
        dot(18.5, 18.5, 2.4)
        line(7.4, 10.8, 16.6, 6.6)
        line(7.4, 13.2, 16.6, 17.4)
    elif name == "analysis":
        path = QPainterPath(QPointF(12, 3))
        path.lineTo(19.5, 6)
        path.lineTo(19.5, 12)
        path.cubicTo(19.5, 16.5, 16, 19.6, 12, 21.2)
        path.cubicTo(8, 19.6, 4.5, 16.5, 4.5, 12)
        path.lineTo(4.5, 6)
        path.closeSubpath()
        p.drawPath(path)
        poly([(8.6, 12.2), (11.2, 14.8), (15.8, 9.6)])
    elif name == "simulation":
        p.drawEllipse(QPointF(12, 12), 8.6, 8.6)
        p.save()
        p.setBrush(color)
        poly([(10, 8.2), (16.4, 12), (10, 15.8)], close=True)
        p.restore()
    elif name == "findings":
        poly([(12, 4), (21, 19.5), (3, 19.5)], close=True)
        line(12, 9.5, 12, 14)
        dot(12, 16.8, 0.9)
    elif name == "reports":
        poly([(6, 3.5), (14, 3.5), (18.5, 8), (18.5, 20.5), (6, 20.5)], close=True)
        poly([(14, 3.5), (14, 8), (18.5, 8)])
        line(9, 12, 15.5, 12)
        line(9, 15.5, 15.5, 15.5)
    elif name == "settings":
        for y, knob in ((6.5, 15.5), (12, 8.5), (17.5, 13)):
            line(4, y, knob - 2.2, y)
            line(knob + 2.2, y, 20, y)
            p.save()
            p.setBrush(QColor("#0D0D0F"))
            p.setPen(_pen(color, width))
            p.drawEllipse(QPointF(knob, y), 2.2, 2.2)
            p.restore()
    elif name == "plus":
        line(12, 5, 12, 19)
        line(5, 12, 19, 12)
    elif name == "minus":
        line(5, 12, 19, 12)
    elif name == "close":
        line(6, 6, 18, 18)
        line(18, 6, 6, 18)
    elif name == "check":
        poly([(5, 12.5), (10, 17.5), (19, 7)])
    elif name == "link":
        dot(5.5, 18.5, 2.4)
        dot(18.5, 5.5, 2.4)
        line(7.3, 16.7, 16.7, 7.3)
        line(9.5, 14.5, 14.5, 9.5)
    elif name == "trash":
        line(4.5, 7, 19.5, 7)
        poly([(6.5, 7), (7.5, 20), (16.5, 20), (17.5, 7)])
        poly([(9.5, 7), (9.5, 4.5), (14.5, 4.5), (14.5, 7)])
        line(10.2, 10.5, 10.5, 16.5)
        line(13.8, 10.5, 13.5, 16.5)
    elif name == "play":
        p.save()
        p.setBrush(color)
        poly([(8, 5.5), (18.5, 12), (8, 18.5)], close=True)
        p.restore()
    elif name == "stop":
        p.save()
        p.setBrush(color)
        rrect(6.5, 6.5, 11, 11, 1.5)
        p.restore()
    elif name == "save":
        poly([(4.5, 4.5), (16.5, 4.5), (19.5, 7.5), (19.5, 19.5), (4.5, 19.5)], close=True)
        rrect(8, 4.5, 7, 5.5, 0.6)
        rrect(7.5, 13, 9, 6.5, 0.6)
    elif name == "export":
        poly([(5, 13), (5, 20), (19, 20), (19, 13)])
        line(12, 16, 12, 4.5)
        poly([(7.8, 8.6), (12, 4.5), (16.2, 8.6)])
    elif name == "import":
        poly([(5, 13), (5, 20), (19, 20), (19, 13)])
        line(12, 4.5, 12, 16)
        poly([(7.8, 11.9), (12, 16), (16.2, 11.9)])
    elif name == "fit":
        poly([(4.5, 9.5), (4.5, 4.5), (9.5, 4.5)])
        poly([(14.5, 4.5), (19.5, 4.5), (19.5, 9.5)])
        poly([(19.5, 14.5), (19.5, 19.5), (14.5, 19.5)])
        poly([(9.5, 19.5), (4.5, 19.5), (4.5, 14.5)])
    elif name in ("zoom-in", "zoom-out", "search"):
        p.drawEllipse(QPointF(10.5, 10.5), 6.2, 6.2)
        line(15.2, 15.2, 20, 20)
        if name == "zoom-in":
            line(7.8, 10.5, 13.2, 10.5)
            line(10.5, 7.8, 10.5, 13.2)
        elif name == "zoom-out":
            line(7.8, 10.5, 13.2, 10.5)
    elif name == "chevron-left":
        poly([(15, 5.5), (8.5, 12), (15, 18.5)])
    elif name == "chevron-right":
        poly([(9, 5.5), (15.5, 12), (9, 18.5)])
    elif name == "chevron-down":
        poly([(5.5, 9), (12, 15.5), (18.5, 9)])
    elif name == "up":
        poly([(6, 14.5), (12, 8.5), (18, 14.5)])
    elif name == "down":
        poly([(6, 9.5), (12, 15.5), (18, 9.5)])
    elif name == "target":
        p.drawEllipse(QPointF(12, 12), 8.5, 8.5)
        p.drawEllipse(QPointF(12, 12), 4.6, 4.6)
        dot(12, 12, 1.4)
    elif name == "layers":
        poly([(12, 4), (20.5, 8.5), (12, 13), (3.5, 8.5)], close=True)
        poly([(3.5, 12.5), (12, 17), (20.5, 12.5)])
        poly([(3.5, 16), (12, 20.5), (20.5, 16)])
    elif name == "shield":
        path = QPainterPath(QPointF(12, 3))
        path.lineTo(19.5, 6)
        path.lineTo(19.5, 12)
        path.cubicTo(19.5, 16.5, 16, 19.6, 12, 21.2)
        path.cubicTo(8, 19.6, 4.5, 16.5, 4.5, 12)
        path.lineTo(4.5, 6)
        path.closeSubpath()
        p.drawPath(path)
    elif name == "folder":
        poly([(3.5, 6.5), (9.5, 6.5), (11.5, 9), (20.5, 9), (20.5, 19), (3.5, 19)], close=True)
    elif name == "info":
        p.drawEllipse(QPointF(12, 12), 8.6, 8.6)
        line(12, 11, 12, 16.5)
        dot(12, 7.8, 0.95)
    # -- device glyphs ------------------------------------------------------
    elif name == "router":
        p.drawEllipse(QPointF(12, 12), 8.6, 8.6)
        line(7.5, 10.2, 16.5, 10.2)
        _arrow_head(p, QPointF(16.5, 10.2), QPointF(1, 0), 2.4)
        line(16.5, 13.8, 7.5, 13.8)
        _arrow_head(p, QPointF(7.5, 13.8), QPointF(-1, 0), 2.4)
    elif name == "switch":
        rrect(3.5, 6.5, 17, 11, 1.8)
        line(7, 10.4, 15.5, 10.4)
        _arrow_head(p, QPointF(15.5, 10.4), QPointF(1, 0), 2.2)
        line(17, 13.6, 8.5, 13.6)
        _arrow_head(p, QPointF(8.5, 13.6), QPointF(-1, 0), 2.2)
    elif name == "firewall":
        rrect(3.5, 5, 17, 14, 1.2)
        line(3.5, 9.7, 20.5, 9.7)
        line(3.5, 14.3, 20.5, 14.3)
        line(9, 5, 9, 9.7)
        line(15, 5, 15, 9.7)
        line(6.2, 9.7, 6.2, 14.3)
        line(12, 9.7, 12, 14.3)
        line(17.8, 9.7, 17.8, 14.3)
        line(9, 14.3, 9, 19)
        line(15, 14.3, 15, 19)
    elif name == "server":
        rrect(6, 3.5, 12, 17, 1.5)
        line(6, 9.2, 18, 9.2)
        line(6, 14.8, 18, 14.8)
        dot(8.6, 6.4, 0.85)
        dot(8.6, 12, 0.85)
        dot(8.6, 17.5, 0.85)
        line(11.5, 6.4, 15.2, 6.4)
        line(11.5, 12, 15.2, 12)
        line(11.5, 17.5, 15.2, 17.5)
    elif name == "workstation":
        rrect(3.5, 4.5, 17, 11, 1.5)
        line(12, 15.5, 12, 18.8)
        line(8, 19.2, 16, 19.2)
        line(7, 8.5, 17, 8.5)
    elif name == "ap":
        dot(12, 17.2, 1.6)
        for r in (4.2, 7.6, 11.0):
            path = QPainterPath()
            rect = QRectF(12 - r, 17.2 - r, 2 * r, 2 * r)
            path.arcMoveTo(rect, 48)
            path.arcTo(rect, 48, 84)
            p.save()
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)
            p.restore()
    elif name == "ids":
        path = QPainterPath(QPointF(3, 12))
        path.quadTo(QPointF(12, 3.6), QPointF(21, 12))
        path.quadTo(QPointF(12, 20.4), QPointF(3, 12))
        p.drawPath(path)
        p.drawEllipse(QPointF(12, 12), 3.2, 3.2)
        dot(12, 12, 1.2)
    elif name == "segment":
        dot(12, 12, 2.2)
        dot(4.5, 12, 1.7)
        dot(12, 5, 1.7)
        dot(19.5, 12, 1.7)
        dot(12, 19, 1.7)
        line(6.2, 12, 9.8, 12)
        line(14.2, 12, 17.8, 12)
        line(12, 6.7, 12, 9.8)
        line(12, 14.2, 12, 17.3)
    else:
        p.drawEllipse(QPointF(12, 12), 7, 7)
    p.restore()


def make_pixmap(name: str, color: str | QColor = "#E8E5DD", size: int = 20, ratio: float = 0.86) -> QPixmap:
    dpr = 2.0
    pm = QPixmap(int(size * dpr), int(size * dpr))
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    rect = QRectF(size * (1 - ratio) / 2.0, size * (1 - ratio) / 2.0, size * ratio, size * ratio)
    draw_glyph(p, name, rect, QColor(color) if isinstance(color, str) else color)
    p.end()
    return pm


def make_icon(name: str, color: str | QColor = "#E8E5DD", size: int = 20) -> QIcon:
    return QIcon(make_pixmap(name, color, size))
