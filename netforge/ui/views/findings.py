"""Findings view: filterable finding list and full evidence-backed detail."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QFontMetrics
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ...core.findings import SEVERITY_ORDER, Finding, severity_rank
from .. import theme
from ..widgets import (
    Chip,
    EmptyState,
    PageHeader,
    SeverityBadge,
    button,
    clear_layout,
    hbox,
    make_label,
    section_label,
    vbox,
)


def combined_findings(bundle) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for mode in ("red", "blue"):
        for f in bundle.findings_for(mode):
            merged.setdefault(f.fingerprint, f)
    return sorted(merged.values(), key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower(), f.code))


class ElidedLabel(QLabel):
    """Single-line label that elides its text with an ellipsis to fit the current width."""

    def __init__(self, text: str, parent: QWidget | None = None, *, muted: bool = False):
        super().__init__(parent)
        self._full = text
        if muted:
            self.setProperty("muted", True)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def set_full_text(self, text: str) -> None:
        self._full = text
        self._elide()

    def resizeEvent(self, event):  # noqa: N802 - Qt API
        self._elide()
        super().resizeEvent(event)

    def _elide(self) -> None:
        fm = QFontMetrics(self.font())
        super().setText(fm.elidedText(self._full, Qt.TextElideMode.ElideRight, max(20, self.width() - 2)))


class FindingRow(QWidget):
    def __init__(self, finding: Finding, parent: QWidget | None = None):
        super().__init__(parent)
        lay = hbox((8, 7, 8, 7), 9)
        lay.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        self.setLayout(lay)
        lay.addWidget(SeverityBadge(finding.severity, compact=True), alignment=Qt.AlignmentFlag.AlignVCenter)
        col = vbox((0, 0, 0, 0), 1)
        title = ElidedLabel(finding.title)
        title.setFont(theme.ui_font(12, "medium"))
        title.setToolTip(finding.title)
        col.addWidget(title)
        sub = ElidedLabel(f"{finding.category}  ·  {finding.perspective} perspective  ·  {finding.id}", muted=True)
        sub.setFont(theme.ui_font(10))
        sub.setToolTip(f"{finding.id} · {finding.code}")
        col.addWidget(sub)
        lay.addLayout(col, 1)
        score = make_label(str(finding.risk_score), font=theme.ui_font(13, "demibold", mono=True))
        score.setStyleSheet(f"color: {theme.severity_color(finding.severity)};")
        score.setFixedWidth(30)
        score.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(score)


class FindingsView(QWidget):
    def __init__(self, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.controller = controller
        self._all: list[Finding] = []
        self._filtered: list[Finding] = []
        self._severity_filter = "all"
        self._selected_id: str | None = None
        self._loading = False

        outer = vbox((0, 0, 0, 0), 0)
        self.setLayout(outer)
        page = QWidget()
        outer.addWidget(page)
        lay = vbox((24, 18, 24, 18), 12)
        page.setLayout(lay)

        head_row = hbox((0, 0, 0, 0), 10)
        self.header = PageHeader("NETFORGE / FINDINGS", "Findings",
                                 "Every finding is derived from the modelled configuration and simulation output. "
                                 "Select a finding to read its evidence, risk scoring and remediation.")
        head_row.addWidget(self.header, 1)
        self.count_label = make_label("", font=theme.ui_font(10, "regular", mono=True), muted=True)
        head_row.addWidget(self.count_label, alignment=Qt.AlignmentFlag.AlignBottom)
        lay.addLayout(head_row)

        # -- filter row ------------------------------------------------------
        frow = hbox((0, 0, 0, 0), 6)
        self._filter_buttons: dict[str, Any] = {}
        for sev, label in [("all", "All"), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")]:
            b = button(label, checkable=True)
            b.setProperty("filter", True)
            b.setChecked(sev == "all")
            b.clicked.connect(lambda checked=False, s=sev: self._set_filter(s))
            self._filter_buttons[sev] = b
            frow.addWidget(b)
        frow.addSpacing(10)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search title, code, evidence ...")
        self.search.setClearButtonEnabled(True)
        self.search.setFixedWidth(280)
        self.search.textChanged.connect(lambda *_: self._apply_filter())
        frow.addWidget(self.search)
        frow.addStretch(1)
        lay.addLayout(frow)

        # -- content ---------------------------------------------------------
        body = hbox((0, 0, 0, 0), 14)
        lay.addLayout(body, 1)

        self.list = QListWidget()
        self.list.setFixedWidth(470)
        self.list.setSpacing(2)
        self.list.setSelectionMode(QListWidget.SelectionMode.SingleSelection)
        self.list.currentRowChanged.connect(self._on_row_changed)
        body.addWidget(self.list)

        detail_card = QFrame()
        detail_card.setObjectName("card")
        dl = vbox((0, 0, 0, 0), 0)
        detail_card.setLayout(dl)
        self.detail_scroll = QScrollArea()
        self.detail_scroll.setWidgetResizable(True)
        self.detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.detail_widget = QWidget()
        self.detail_lay = vbox((20, 16, 20, 20), 8)
        self.detail_widget.setLayout(self.detail_lay)
        self.detail_scroll.setWidget(self.detail_widget)
        dl.addWidget(self.detail_scroll)
        body.addWidget(detail_card, 1)

    # -- filtering -------------------------------------------------------------

    def _set_filter(self, severity: str) -> None:
        self._severity_filter = severity
        for sev, b in self._filter_buttons.items():
            b.setChecked(sev == severity)
        self._apply_filter()

    def _apply_filter(self) -> None:
        text = self.search.text().strip().lower()
        out: list[Finding] = []
        for f in self._all:
            if self._severity_filter != "all" and f.severity != self._severity_filter:
                continue
            if text:
                hay = " ".join([f.title, f.description, f.code, f.category, f.id] + f.evidence).lower()
                if text not in hay:
                    continue
            out.append(f)
        self._filtered = out
        self._populate_list()

    def _populate_list(self) -> None:
        self._loading = True
        self.list.blockSignals(True)
        self.list.clear()
        self.count_label.setText(f"{len(self._filtered)} of {len(self._all)} finding(s)")
        target = -1
        for idx, f in enumerate(self._filtered):
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, f.id)
            item.setSizeHint(QSize(440, 56))
            self.list.addItem(item)
            self.list.setItemWidget(item, FindingRow(f))
            if f.id == self._selected_id:
                target = idx
        if target < 0 and self._filtered:
            target = 0
        if target >= 0:
            self.list.setCurrentRow(target)
        self.list.blockSignals(False)
        self._loading = False
        if target >= 0:
            self._selected_id = self._filtered[target].id
            self._build_detail(self._filtered[target])
        elif self._all:
            self._selected_id = None
            self._build_no_match()
        else:
            self._selected_id = None
            self._build_empty()

    def _on_row_changed(self, row: int) -> None:
        if self._loading:
            return
        if 0 <= row < len(self._filtered):
            f = self._filtered[row]
            self._selected_id = f.id
            self._build_detail(f)

    # -- public ------------------------------------------------------------------

    def refresh(self) -> None:
        c = self.controller
        self._all = combined_findings(c.analysis) if c.analysis is not None else []
        self._apply_filter()

    def select_finding(self, finding_id: str) -> None:
        self._severity_filter = "all"
        for sev, b in self._filter_buttons.items():
            b.setChecked(sev == "all")
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self._selected_id = finding_id
        self._apply_filter()
        for idx, f in enumerate(self._filtered):
            if f.id == finding_id:
                self._loading = True
                self.list.setCurrentRow(idx)
                self._loading = False
                self._build_detail(f)
                break

    # -- detail rendering ----------------------------------------------------------

    def _clear_detail(self) -> None:
        clear_layout(self.detail_lay)

    def _build_empty(self) -> None:
        self._clear_detail()
        state = EmptyState("findings", "No analysis yet",
                           "Run the analysis to generate findings from the current topology and policies.")
        btn = button("Run analysis", variant="primary", icon="analysis")
        btn.clicked.connect(lambda: self.controller.run_analysis())
        state.add_widget(btn)
        self.detail_lay.addWidget(state)

    def _build_no_match(self) -> None:
        self._clear_detail()
        state = EmptyState("search", "No matching findings",
                           "Adjust the severity filter or the search text to see other findings.")
        self.detail_lay.addWidget(state)

    def _build_detail(self, f: Finding) -> None:
        self._clear_detail()
        project = self.controller.project
        lay = self.detail_lay

        lay.addWidget(make_label("FINDING", font=theme.ui_font(10, "demibold", letter_spacing=2.2), gold=True))
        meta = hbox((0, 0, 0, 0), 8)
        meta.addWidget(SeverityBadge(f.severity))
        score = make_label(f"RISK {f.risk_score} / 100", font=theme.ui_font(11, "demibold", mono=True))
        score.setStyleSheet(f"color: {theme.severity_color(f.severity)};")
        meta.addWidget(score)
        meta.addWidget(Chip(f.category, theme.GOLD))
        meta.addWidget(Chip("Red Team" if f.perspective == "red" else ("Blue Team" if f.perspective == "blue" else "Red + Blue"), theme.MUTED))
        meta.addStretch(1)
        meta.addWidget(make_label(f.id, font=theme.ui_font(10, "regular", mono=True), muted=True))
        lay.addLayout(meta)

        lay.addWidget(make_label(f.title, font=theme.ui_font(19, "demibold"), wrap=True))
        desc = make_label(f.description, wrap=True, font=theme.ui_font(13))
        desc.setStyleSheet(f"color: {theme.TEXT_SOFT};")
        lay.addWidget(desc)

        lay.addSpacing(4)
        lay.addWidget(section_label("Why it matters"))
        lay.addWidget(make_label(f.why_it_matters, muted=True, wrap=True, font=theme.ui_font(12)))

        # Affected devices / segments.
        lay.addWidget(section_label("Affected"))
        dev_names = []
        if project is not None:
            for did in f.affected_devices:
                d = project.device(did)
                dev_names.append(d.name if d else did)
        aff = hbox((0, 0, 0, 0), 6)
        aff.setAlignment(Qt.AlignmentFlag.AlignLeft)
        if dev_names:
            for nm in dev_names[:10]:
                aff.addWidget(Chip(nm, theme.INFO))
            if len(dev_names) > 10:
                aff.addWidget(make_label(f"+{len(dev_names) - 10}", muted=True, font=theme.ui_font(11)))
        else:
            aff.addWidget(make_label("No specific device (applies to the whole topology).", muted=True, font=theme.ui_font(12)))
        lay.addLayout(aff)
        if f.affected_segments:
            seg = make_label("Segments: " + "  ·  ".join(f.affected_segments), muted=True, wrap=True, font=theme.ui_font(12))
            lay.addWidget(seg)

        # Evidence.
        if f.evidence:
            lay.addWidget(section_label("Evidence from the model and simulation"))
            ev_frame = QFrame()
            ev_frame.setObjectName("inset")
            ev_lay = vbox((12, 10, 12, 10), 6)
            ev_frame.setLayout(ev_lay)
            for e in f.evidence:
                lbl = make_label("•  " + e, wrap=True, font=theme.ui_font(11, "regular", mono=True))
                lbl.setStyleSheet(f"color: {theme.TEXT_SOFT};")
                lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                ev_lay.addWidget(lbl)
            lay.addWidget(ev_frame)

        # Risk scoring.
        if f.score_breakdown:
            lay.addWidget(section_label("Risk scoring"))
            box = vbox((0, 0, 0, 0), 2)
            for line in f.score_breakdown:
                box.addWidget(make_label(line, wrap=True, font=theme.ui_font(11), muted=True))
            lay.addLayout(box)

        # Remediation.
        lay.addWidget(section_label("Recommended remediation"))
        rem = QFrame()
        rem.setObjectName("remedy")
        rl = vbox((14, 12, 14, 12), 4)
        rem.setLayout(rl)
        rl.addWidget(make_label("REMEDIATION", font=theme.ui_font(9, "demibold", letter_spacing=1.8), gold=True))
        rt = make_label(f.remediation, wrap=True, font=theme.ui_font(12))
        rt.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        rl.addWidget(rt)
        lay.addWidget(rem)

        # Actions.
        actions = hbox((0, 6, 0, 0), 8)
        locate = button("Locate on map", variant="ghost", icon="target", tooltip="Show the affected devices in the Network Designer")
        locate.setEnabled(bool(f.affected_devices))
        locate.clicked.connect(lambda: self.controller.locate_devices(f.affected_devices, f.title))
        actions.addWidget(locate)
        copy_btn = button("Copy remediation", variant="ghost", icon="export")
        copy_btn.clicked.connect(lambda: self._copy_remediation(f))
        actions.addWidget(copy_btn)
        actions.addStretch(1)
        lay.addLayout(actions)
        lay.addStretch(1)

    def _copy_remediation(self, f: Finding) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(f"{f.title}\n\n{f.remediation}")
            self.controller.logger.info("Copied remediation for %s to the clipboard", f.id)
