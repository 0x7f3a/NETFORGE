"""Overview view: project summary, posture, severity distribution and zones."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea, QVBoxLayout, QWidget

from ...core.findings import severity_rank
from .. import theme
from ..widgets import (
    PageHeader,
    PostureGauge,
    SeverityBadge,
    SeverityBar,
    StatTile,
    button,
    clear_layout,
    hbox,
    make_label,
    section_label,
    vbox,
)


def _combined_findings(bundle) -> list:
    merged: dict[str, Any] = {}
    for mode in ("red", "blue"):
        for f in bundle.findings_for(mode):
            merged.setdefault(f.fingerprint, f)
    return sorted(merged.values(), key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower()))


class OverviewView(QWidget):
    def __init__(self, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.controller = controller

        outer = vbox((0, 0, 0, 0), 0)
        self.setLayout(outer)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer.addWidget(scroll)
        page = QWidget()
        scroll.setWidget(page)
        lay = vbox((24, 18, 24, 24), 14)
        page.setLayout(lay)

        self.header = PageHeader("NETFORGE / OVERVIEW", "Overview", "")
        lay.addWidget(self.header)

        # -- stat tiles ------------------------------------------------------
        tiles_row = hbox((0, 0, 0, 0), 10)
        self.tiles: dict[str, StatTile] = {}
        for key, label in [
            ("devices", "Devices"),
            ("links", "Links"),
            ("zones", "Zones"),
            ("subnets", "Subnets"),
            ("services", "Services"),
            ("requirements", "Requirements"),
        ]:
            tile = StatTile(label)
            self.tiles[key] = tile
            tiles_row.addWidget(tile, 1)
        lay.addLayout(tiles_row)

        # -- posture + severity ----------------------------------------------
        mid = hbox((0, 0, 0, 0), 14)

        posture_card = QFrame()
        posture_card.setObjectName("card")
        pl = hbox((18, 16, 18, 16), 14)
        posture_card.setLayout(pl)
        self.gauge = PostureGauge()
        pl.addWidget(self.gauge, alignment=Qt.AlignmentFlag.AlignTop)
        pv = vbox((0, 0, 0, 0), 4)
        pv.addWidget(section_label("Security posture"))
        self.red_line = make_label("Red Team  —", font=theme.ui_font(14, "demibold"))
        self.blue_line = make_label("Blue Team  —", font=theme.ui_font(14, "demibold"))
        self.posture_note = make_label("", muted=True, wrap=True, font=theme.ui_font(12))
        pv.addWidget(self.red_line)
        pv.addWidget(self.blue_line)
        pv.addWidget(self.posture_note)
        pv.addSpacing(4)
        self.run_btn = button("Run analysis", variant="primary", icon="analysis")
        self.run_btn.clicked.connect(lambda: self.controller.run_analysis())
        pv.addWidget(self.run_btn, alignment=Qt.AlignmentFlag.AlignLeft)
        pv.addStretch(1)
        pl.addLayout(pv, 1)
        mid.addWidget(posture_card, 5)

        sev_card = QFrame()
        sev_card.setObjectName("card")
        sl = vbox((18, 16, 18, 16), 8)
        sev_card.setLayout(sl)
        sl.addWidget(section_label("Findings by severity"))
        self.sev_bar = SeverityBar()
        sl.addWidget(self.sev_bar)
        self.sev_row = hbox((0, 0, 0, 0), 14)
        sl.addLayout(self.sev_row)
        sl.addSpacing(2)
        sl.addWidget(section_label("Top findings"))
        self.top_box = vbox((0, 0, 0, 0), 6)
        sl.addLayout(self.top_box)
        sl.addStretch(1)
        mid.addWidget(sev_card, 4)
        lay.addLayout(mid)

        # -- zones + quick actions --------------------------------------------
        bottom = hbox((0, 0, 0, 0), 14)

        zones_card = QFrame()
        zones_card.setObjectName("card")
        zl = vbox((18, 16, 18, 16), 8)
        zones_card.setLayout(zl)
        zl.addWidget(section_label("Zones and trust"))
        self.zones_box = vbox((0, 0, 0, 0), 7)
        zl.addLayout(self.zones_box)
        zl.addStretch(1)
        bottom.addWidget(zones_card, 5)

        quick_card = QFrame()
        quick_card.setObjectName("card")
        ql = vbox((18, 16, 18, 16), 8)
        quick_card.setLayout(ql)
        ql.addWidget(section_label("Quick actions"))
        for text, icon, view_key in [
            ("Open Network Designer", "designer", "designer"),
            ("Run a scenario", "simulation", "simulation"),
            ("Review findings", "findings", "findings"),
            ("Build a report", "reports", "reports"),
        ]:
            b = button(text, variant="ghost", icon=icon)
            b.clicked.connect(lambda checked=False, k=view_key: self.controller.set_view(k))
            ql.addWidget(b)
        self.latest_sim = make_label("", muted=True, wrap=True, font=theme.ui_font(12))
        ql.addWidget(self.latest_sim)
        ql.addStretch(1)
        bottom.addWidget(quick_card, 4)
        lay.addLayout(bottom)
        lay.addStretch(1)

    # -- refresh -------------------------------------------------------------

    def refresh(self) -> None:
        c = self.controller
        project = c.project
        if project is None:
            return
        self.header.title.setText(project.name)
        self.header.subtitle.setText(project.description or "No description.")
        self.header.subtitle.setVisible(True)

        n_services = sum(len(d.enabled_services()) for d in project.devices)
        self.tiles["devices"].set(str(len(project.devices)), f"{sum(1 for d in project.devices if d.kind == 'firewall')} firewall(s)")
        self.tiles["links"].set(str(len(project.links)), "point-to-point")
        self.tiles["zones"].set(str(len(project.zones)), "trust boundaries")
        self.tiles["subnets"].set(str(len(project.derived_subnets())), f"{len(project.vlans)} VLAN record(s)")
        self.tiles["services"].set(str(n_services), "enabled services")
        self.tiles["requirements"].set(str(len(project.requirements)), "intended flows")

        bundle = c.analysis
        if bundle is None:
            self.gauge.set_value(100, "A")
            self.red_line.setText("Red Team  —  not analyzed")
            self.blue_line.setText("Blue Team  —  not analyzed")
            self.posture_note.setText("Run an analysis to score this topology, or wait for the automatic analysis to finish.")
            self.sev_bar.set_counts({})
            clear_layout(self.sev_row)
            self.sev_row.addWidget(make_label("No findings yet.", muted=True, font=theme.ui_font(12)))
            clear_layout(self.top_box)
            self.top_box.addWidget(make_label("Findings appear here after analysis.", muted=True, wrap=True, font=theme.ui_font(12)))
        else:
            rs, rg = bundle.posture_for("red")
            bs, bg = bundle.posture_for("blue")
            overall_score = int(round((rs + bs) / 2))
            self.gauge.set_value(overall_score, _grade_for(overall_score), "Overall")
            self.red_line.setText(f"Red Team   {rs} / 100   ·   grade {rg}")
            self.blue_line.setText(f"Blue Team  {bs} / 100   ·   grade {bg}")

            findings = _combined_findings(bundle)
            counts: dict[str, int] = {}
            for f in findings:
                counts[f.severity] = counts.get(f.severity, 0) + 1
            self.sev_bar.set_counts(counts)
            clear_layout(self.sev_row)
            for sev in ("critical", "high", "medium", "low", "info"):
                n = counts.get(sev, 0)
                lbl = make_label(f"{n} {sev}", font=theme.ui_font(11, "medium"))
                lbl.setStyleSheet(f"color: {theme.severity_color(sev)};")
                self.sev_row.addWidget(lbl)
            self.sev_row.addStretch(1)

            clear_layout(self.top_box)
            if not findings:
                self.top_box.addWidget(make_label("No findings. The modelled configuration passed every check.",
                                                  muted=True, wrap=True, font=theme.ui_font(12)))
            for f in findings[:4]:
                row = hbox((0, 0, 0, 0), 8)
                row.addWidget(SeverityBadge(f.severity, compact=True))
                title = f.title if len(f.title) <= 58 else f.title[:55] + "…"
                link = QPushButton(title)
                link.setProperty("variant", "link")
                link.setCursor(Qt.CursorShape.PointingHandCursor)
                link.setToolTip(f.title)
                link.clicked.connect(lambda checked=False, fid=f.id: self.controller.open_finding(fid))
                row.addWidget(link, 1)
                score = make_label(str(f.risk_score), font=theme.ui_font(11, "demibold", mono=True), muted=True)
                row.addWidget(score)
                self.top_box.addLayout(row)

            stale = c.analysis_stale
            self.posture_note.setText(
                f"{len(findings)} distinct finding(s) across both perspectives · "
                + ("topology changed since this analysis." if stale else f"analyzed {bundle.generated_at.replace('T', ' ')}.")
            )
            self.run_btn.setText("Re-run analysis" if stale else "Run analysis")

        # Zones list.
        clear_layout(self.zones_box)
        if not project.zones:
            self.zones_box.addWidget(make_label("No zones defined.", muted=True))
        for z in sorted(project.zones, key=lambda z: -z.trust):
            row = hbox((0, 0, 0, 0), 10)
            dot = QLabel()
            dot.setFixedSize(10, 10)
            dot.setStyleSheet(f"background: {z.color}; border-radius: 5px;")
            row.addWidget(dot)
            name = make_label(z.name, font=theme.ui_font(12, "medium"))
            name.setMinimumWidth(110)
            row.addWidget(name)
            row.addWidget(make_label(f"trust {z.trust}", font=theme.ui_font(11, mono=True), muted=True))
            row.addStretch(1)
            n = len(project.zone_devices(z.id))
            row.addWidget(make_label(f"{n} device" + ("" if n == 1 else "s"), font=theme.ui_font(11), muted=True))
            self.zones_box.addLayout(row)

        # Latest simulation.
        if c.simulations:
            latest = max(c.simulations.values(), key=lambda r: r.ran_at)
            m = latest.metrics()
            self.latest_sim.setText(
                f"Latest scenario: {latest.scenario_name} · {m['reachable']} of {m['attempts']} attempted flow(s) "
                f"reached their target, {m['blocked']} blocked, {m['alerts']} alert(s)."
            )
        else:
            self.latest_sim.setText("No scenario has been run yet.")


def _grade_for(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"
