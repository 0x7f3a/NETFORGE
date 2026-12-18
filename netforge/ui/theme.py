"""Visual identity for NETFORGE.

Palette: deep black, charcoal, muted gold and neutral grey, inspired by
Japanese minimalism and professional engineering tools.  Gold is reserved for
active states, important indicators and highlights.
"""
from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication, QWidget

# ---------------------------------------------------------------------------
# Palette
# ---------------------------------------------------------------------------

BG = "#0B0B0D"
PANEL = "#121214"
PANEL_ALT = "#17171A"
ELEV = "#1C1C20"
HOVER = "#232328"
BORDER = "#25252A"
BORDER_STRONG = "#35353C"

TEXT = "#E8E5DD"
TEXT_SOFT = "#CBC8BF"
MUTED = "#8C8A84"
FAINT = "#5C5A56"

GOLD = "#C8A24A"
GOLD_BRIGHT = "#DDBB63"
GOLD_DEEP = "#8F7534"
GOLD_DIM = "#352D1D"
GOLD_INK = "#15120A"

OK = "#7FA37A"
WARN = "#D4824F"
DANGER = "#D0574C"
INFO = "#7C93A6"

SEVERITY_COLORS = {
    "critical": "#D0574C",
    "high": "#D4824F",
    "medium": "#C8A24A",
    "low": "#7C93A6",
    "info": "#8A8A8F",
}

ZONE_FALLBACK = "#6C6C70"

UI_FONT = "DejaVu Sans"
MONO_FONT = "DejaVu Sans Mono"

_FONT_CANDIDATES = ["Inter", "Noto Sans", "IBM Plex Sans", "Cantarell", "Liberation Sans", "DejaVu Sans"]
_MONO_CANDIDATES = ["JetBrains Mono", "IBM Plex Mono", "Noto Sans Mono", "Liberation Mono", "DejaVu Sans Mono"]


def qcolor(value: str, alpha: int | None = None) -> QColor:
    c = QColor(value)
    if alpha is not None:
        c.setAlpha(alpha)
    return c


def severity_color(severity: str) -> str:
    return SEVERITY_COLORS.get(severity, SEVERITY_COLORS["info"])


def _pick_family(candidates: list[str]) -> str:
    try:
        families = set(QFontDatabase.families())
    except Exception:  # pragma: no cover - depends on platform
        return candidates[-1]
    for name in candidates:
        if name in families:
            return name
    return candidates[-1]


def ui_font(size: int = 13, weight: str = "regular", mono: bool = False, letter_spacing: float = 0.0) -> QFont:
    """Build a QFont with pixel size, weight name and optional tracking."""
    weight_map = {
        "light": QFont.Weight.Light,
        "regular": QFont.Weight.Normal,
        "medium": QFont.Weight.Medium,
        "demibold": QFont.Weight.DemiBold,
        "bold": QFont.Weight.Bold,
    }
    f = QFont(MONO_FONT if mono else UI_FONT)
    f.setPixelSize(size)
    f.setWeight(weight_map.get(weight, QFont.Weight.Normal))
    if letter_spacing:
        f.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, letter_spacing)
    return f


def stylesheet() -> str:
    return f"""
* {{ outline: none; }}
QWidget {{ color: {TEXT}; font-family: "{UI_FONT}"; font-size: 13px; }}
QMainWindow, QDialog {{ background: {BG}; }}
QToolTip {{ background: {ELEV}; color: {TEXT}; border: 1px solid {BORDER_STRONG}; padding: 4px 7px; }}
QLabel#dirtyLabel {{ font-family: "{MONO_FONT}"; font-size: 10px; color: {MUTED}; padding: 3px 7px; }}
QLabel#dirtyLabel[dirty="true"] {{ color: {GOLD_BRIGHT}; }}

QFrame#navRail {{ background: #0D0D0F; border-right: 1px solid {BORDER}; }}
QFrame#topBar {{ background: {PANEL}; border-bottom: 1px solid {BORDER}; }}
QFrame#bottomPanel {{ background: {PANEL}; border-top: 1px solid {BORDER}; }}
QFrame#card, QFrame#panel {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 4px; }}
QFrame#statTile {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 4px; }}
QFrame#inset {{ background: #0F0F11; border: 1px solid {BORDER}; border-radius: 3px; }}
QFrame#remedy {{ background: #15140F; border: 1px solid #3A3220; border-radius: 3px; }}
QFrame#canvasFrame {{ background: #0E0E10; border: 1px solid {BORDER}; border-radius: 4px; }}
QFrame#palette {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 4px; }}
QFrame#divider {{ background: {BORDER}; max-height: 1px; min-height: 1px; border: none; }}

QLabel#pageTitle {{ font-size: 22px; font-weight: 600; color: {TEXT}; }}
QLabel#cardTitle {{ font-size: 14px; font-weight: 600; color: {TEXT}; }}
QLabel[muted="true"] {{ color: {MUTED}; }}
QLabel[faint="true"] {{ color: {FAINT}; }}
QLabel[gold="true"] {{ color: {GOLD}; }}
QLabel#statusPill {{ font-family: "{MONO_FONT}"; font-size: 10px; font-weight: 700; padding: 4px 10px;
    border: 1px solid {BORDER_STRONG}; border-radius: 2px; background: #0F0F11; color: {MUTED}; }}
QLabel#statusPill[state="busy"] {{ color: {GOLD_BRIGHT}; border-color: {GOLD_DEEP}; background: {GOLD_DIM}; }}
QLabel#statusPill[state="ok"] {{ color: {OK}; border-color: #3C5139; }}
QLabel#statusPill[state="warn"] {{ color: {WARN}; border-color: #5C4028; }}
QLabel#statusPill[state="error"] {{ color: {DANGER}; border-color: #5A2E2A; }}

QPushButton {{ background: {ELEV}; border: 1px solid {BORDER_STRONG}; border-radius: 3px; padding: 6px 13px;
    color: {TEXT}; font-size: 12px; }}
QPushButton:hover {{ border-color: {GOLD_DEEP}; color: {GOLD_BRIGHT}; }}
QPushButton:pressed {{ background: #26262B; }}
QPushButton:disabled {{ color: {FAINT}; border-color: {BORDER}; background: #141416; }}
QPushButton[variant="primary"] {{ background: {GOLD}; color: {GOLD_INK}; border: 1px solid {GOLD}; font-weight: 700; }}
QPushButton[variant="primary"]:hover {{ background: {GOLD_BRIGHT}; border-color: {GOLD_BRIGHT}; color: {GOLD_INK}; }}
QPushButton[variant="primary"]:pressed {{ background: {GOLD_DEEP}; }}
QPushButton[variant="primary"]:disabled {{ background: #2A2418; border-color: #2A2418; color: #6B5F42; }}
QPushButton[variant="ghost"] {{ background: transparent; border: 1px solid {BORDER_STRONG}; }}
QPushButton[variant="ghost"]:hover {{ border-color: {GOLD_DEEP}; color: {GOLD_BRIGHT}; background: {GOLD_DIM}; }}
QPushButton[variant="danger"] {{ color: #E2A39C; border-color: #4E2A27; background: transparent; }}
QPushButton[variant="danger"]:hover {{ border-color: {DANGER}; color: #F1BDB7; background: #251312; }}
QPushButton[variant="link"] {{ background: transparent; border: none; color: {GOLD}; padding: 2px 0; text-align: left; }}
QPushButton[variant="link"]:hover {{ color: {GOLD_BRIGHT}; }}
QPushButton:checked {{ border-color: {GOLD}; color: {GOLD_BRIGHT}; background: {GOLD_DIM}; }}
QPushButton[seg="true"] {{ border-radius: 0; padding: 6px 16px; font-size: 11px; letter-spacing: 0.4px; }}
QPushButton[seg="first"] {{ border-top-left-radius: 3px; border-bottom-left-radius: 3px; border-top-right-radius: 0; border-bottom-right-radius: 0; }}
QPushButton[seg="last"] {{ border-top-right-radius: 3px; border-bottom-right-radius: 3px; border-top-left-radius: 0; border-bottom-left-radius: 0; }}
QPushButton[filter="true"] {{ padding: 4px 11px; font-size: 11px; }}

QToolButton {{ background: transparent; border: 1px solid transparent; border-radius: 3px; padding: 5px; color: {MUTED}; }}
QToolButton:hover {{ background: {HOVER}; color: {TEXT}; }}
QToolButton:pressed {{ background: {GOLD_DIM}; }}
QToolButton:checked {{ background: {GOLD_DIM}; color: {GOLD_BRIGHT}; border-color: {GOLD_DEEP}; }}
QToolButton#navButton {{ text-align: left; padding: 9px 14px; border: none; border-left: 2px solid transparent;
    border-radius: 0; font-size: 12px; color: {MUTED}; }}
QToolButton#navButton:hover {{ background: #141417; color: {TEXT}; }}
QToolButton#navButton:checked {{ background: #15140E; color: {GOLD_BRIGHT}; border-left: 2px solid {GOLD}; }}
QToolButton#paletteButton {{ text-align: left; padding: 6px 8px; border: 1px solid transparent; border-radius: 3px;
    font-size: 12px; color: {TEXT_SOFT}; }}
QToolButton#paletteButton:hover {{ background: {HOVER}; color: {TEXT}; border-color: {BORDER_STRONG}; }}
QToolButton#paletteButton:checked {{ background: {GOLD_DIM}; color: {GOLD_BRIGHT}; border: 1px solid {GOLD_DEEP}; }}
QToolButton[combo="true"] {{ background: #0E0E10; border: 1px solid {BORDER_STRONG}; border-radius: 3px; padding: 5px 8px;
    text-align: left; color: {TEXT}; font-size: 12px; }}
QToolButton[combo="true"]:hover {{ border-color: {GOLD_DEEP}; }}
QToolButton[combo="true"]::menu-indicator {{ image: none; width: 0; height: 0; }}
QFrame#scenarioCard {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 4px; }}
QFrame#scenarioCard:hover {{ border-color: {GOLD_DEEP}; }}
QFrame#scenarioCard[selected="true"] {{ background: #17150F; border-color: {GOLD}; }}
QFrame#rowCard {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 4px; }}
QFrame#rowCard:hover {{ border-color: {GOLD_DEEP}; }}

QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox {{
    background: #0E0E10; border: 1px solid {BORDER_STRONG}; border-radius: 3px; padding: 5px 7px;
    color: {TEXT}; selection-background-color: {GOLD_DEEP}; selection-color: #FFFFFF; }}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {GOLD_DEEP}; }}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled, QPlainTextEdit:disabled {{ color: {MUTED}; background: #131315; }}
QLineEdit[invalid="true"] {{ border-color: {DANGER}; }}
QComboBox {{ padding-right: 20px; }}
QComboBox::drop-down {{ border: none; width: 20px; }}
QComboBox::down-arrow {{ image: none; border-left: 4px solid transparent; border-right: 4px solid transparent;
    border-top: 5px solid {MUTED}; width: 0; height: 0; margin-right: 6px; }}
QComboBox QAbstractItemView {{ background: {ELEV}; border: 1px solid {BORDER_STRONG}; outline: 0;
    selection-background-color: {GOLD_DIM}; selection-color: {GOLD_BRIGHT}; color: {TEXT}; }}

QCheckBox {{ spacing: 7px; color: {TEXT_SOFT}; font-size: 12px; }}
QCheckBox::indicator {{ width: 13px; height: 13px; border: 1px solid {BORDER_STRONG}; border-radius: 2px; background: #0E0E10; }}
QCheckBox::indicator:hover {{ border-color: {GOLD_DEEP}; }}
QCheckBox::indicator:checked {{ background: {GOLD}; border-color: {GOLD}; }}

QTabWidget::pane {{ border: none; border-top: 1px solid {BORDER}; top: -1px; }}
QTabBar::tab {{ background: transparent; color: {MUTED}; padding: 7px 14px; border: none;
    border-bottom: 2px solid transparent; font-size: 11px; }}
QTabBar::tab:selected {{ color: {GOLD_BRIGHT}; border-bottom: 2px solid {GOLD}; }}
QTabBar::tab:hover {{ color: {TEXT}; }}

QTableWidget, QTableView, QListWidget, QTreeWidget {{ background: transparent; border: 1px solid {BORDER};
    border-radius: 3px; gridline-color: transparent; alternate-background-color: #131316;
    selection-background-color: {GOLD_DIM}; selection-color: {TEXT}; }}
QTableWidget::item, QListWidget::item {{ padding: 5px 6px; border-bottom: 1px solid #1B1B1F; color: {TEXT_SOFT}; }}
QListWidget::item:selected, QTableWidget::item:selected {{ background: {GOLD_DIM}; color: {TEXT}; }}
QListWidget::item:hover {{ background: #17171A; }}
QHeaderView::section {{ background: {PANEL}; color: {MUTED}; border: none; border-bottom: 1px solid {BORDER_STRONG};
    padding: 5px 6px; font-size: 10px; font-weight: 700; }}
QTableCornerButton::section {{ background: {PANEL}; border: none; }}
QTableWidget {{ alternate-background-color: #101012; }}
QAbstractScrollArea {{ background: transparent; }}
QAbstractScrollArea#plainArea, QPlainTextEdit#logView {{ background: #0E0E10; border: 1px solid {BORDER}; font-family: "{MONO_FONT}"; font-size: 11px; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #2D2D33; border-radius: 4px; min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background: {GOLD_DEEP}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #2D2D33; border-radius: 4px; min-width: 24px; }}
QScrollBar::handle:horizontal:hover {{ background: {GOLD_DEEP}; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QSplitter::handle {{ background: {BORDER}; }}
QSplitter::handle:horizontal {{ width: 1px; }}
QSplitter::handle:vertical {{ height: 1px; }}
QSplitter::handle:hover {{ background: {GOLD_DEEP}; }}

QMenu {{ background: {ELEV}; border: 1px solid {BORDER_STRONG}; padding: 4px; }}
QMenu::item {{ padding: 5px 22px 5px 12px; color: {TEXT_SOFT}; border-radius: 2px; }}
QMenu::item:selected {{ background: {GOLD_DIM}; color: {GOLD_BRIGHT}; }}
QMenu::item:disabled {{ color: {FAINT}; }}
QMenu::separator {{ height: 1px; background: {BORDER}; margin: 4px 6px; }}
QMenu::indicator {{ width: 12px; height: 12px; }}

QProgressBar {{ background: #0E0E10; border: 1px solid {BORDER}; border-radius: 2px; max-height: 4px; min-height: 4px; }}
QProgressBar::chunk {{ background: {GOLD}; }}

QTextBrowser {{ background: #FCFBF8; color: #1B1B1D; border: 1px solid {BORDER}; border-radius: 3px; padding: 6px; }}

QMessageBox {{ background: {PANEL}; }}
QMessageBox QLabel {{ color: {TEXT}; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
"""


def apply_theme(app: QApplication) -> None:
    """Install fonts, palette and stylesheet on the application."""
    global UI_FONT, MONO_FONT
    UI_FONT = _pick_family(_FONT_CANDIDATES)
    MONO_FONT = _pick_family(_MONO_CANDIDATES)
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, qcolor(BG))
    palette.setColor(QPalette.ColorRole.WindowText, qcolor(TEXT))
    palette.setColor(QPalette.ColorRole.Base, qcolor("#0E0E10"))
    palette.setColor(QPalette.ColorRole.AlternateBase, qcolor(PANEL))
    palette.setColor(QPalette.ColorRole.Text, qcolor(TEXT))
    palette.setColor(QPalette.ColorRole.Button, qcolor(ELEV))
    palette.setColor(QPalette.ColorRole.ButtonText, qcolor(TEXT))
    palette.setColor(QPalette.ColorRole.Highlight, qcolor(GOLD_DEEP))
    palette.setColor(QPalette.ColorRole.HighlightedText, qcolor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.ToolTipBase, qcolor(ELEV))
    palette.setColor(QPalette.ColorRole.ToolTipText, qcolor(TEXT))
    palette.setColor(QPalette.ColorRole.PlaceholderText, qcolor(FAINT))
    app.setPalette(palette)
    app.setFont(ui_font(13))
    app.setStyleSheet(stylesheet())


def repolish(widget: QWidget) -> None:
    """Re-apply the stylesheet after changing a dynamic property."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def set_prop(widget: QWidget, name: str, value) -> None:
    widget.setProperty(name, value)
    repolish(widget)
