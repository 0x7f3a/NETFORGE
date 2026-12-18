"""Application entry point for the NETFORGE desktop shell."""
from __future__ import annotations

import logging
import sys
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QApplication

from .. import __app_name__, __version__
from . import theme


def _configure_logging(verbose: bool = False) -> None:
    root = logging.getLogger("netforge")
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-7s  %(name)s  %(message)s", "%H:%M:%S"))
        root.addHandler(handler)
    root.propagate = False


def _logo_pixmap(size: int) -> QPixmap:
    """Paint the NETFORGE mark (open ring around an angular N) for window icons."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    s = float(size)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#131316"))
    p.drawRoundedRect(QRectF(0, 0, s, s), s * 0.2, s * 0.2)
    cx = cy = s / 2.0
    r = s * 0.32
    ring = QPen(QColor(theme.GOLD), s * 0.055)
    ring.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(ring)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawArc(QRectF(cx - r, cy - r, 2 * r, 2 * r), 118 * 16, 304 * 16)
    a = s * 0.155
    n_pen = QPen(QColor(theme.TEXT), s * 0.06)
    n_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    n_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(n_pen)
    path = QPainterPath(QPointF(cx - a, cy + a))
    path.lineTo(cx - a, cy - a)
    path.lineTo(cx + a, cy + a)
    path.lineTo(cx + a, cy - a)
    p.drawPath(path)
    p.end()
    return pm


def _logo_icon() -> QIcon:
    icon = QIcon()
    for size in (32, 64, 128, 256):
        icon.addPixmap(_logo_pixmap(size))
    return icon


def run(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    verbose = "--verbose" in argv or "-v" in argv
    _configure_logging(verbose)
    log = logging.getLogger("netforge.app")

    app = QApplication.instance() or QApplication(argv)
    app.setApplicationName(__app_name__)
    app.setApplicationDisplayName(__app_name__)
    app.setOrganizationName("NETFORGE")
    app.setApplicationVersion(__version__)
    app.setWindowIcon(_logo_icon())
    theme.apply_theme(app)
    log.info("Starting %s %s", __app_name__, __version__)

    from .main_window import MainWindow  # imported after QApplication exists

    window = MainWindow()
    window.show()

    # Optional: open a project file passed on the command line.
    for arg in argv[1:]:
        if arg.startswith("-"):
            continue
        path = Path(arg).expanduser()
        if path.is_file():
            window.open_project_file(path)
            break
    return int(app.exec())


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run())
