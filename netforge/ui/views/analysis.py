"""Security Analysis view: Red Team / Blue Team perspectives, metrics and what-if comparison."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ...core.analysis import AnalysisBundle, WhatIfDiff, compare_bundles
from ...core.findings import SEVERITY_ORDER
from .. import theme
from ..widgets import (
    PageHeader,
    PostureGauge,
    SeverityBadge,
    StatTile,
    button,
    clear_layout,
    hbox,
    make_label,
    section_label,
    vbox,
)

_MODE_TEXT = {
    "red": "Red Team perspective: what an actor can reach, which services are exposed, and where attack paths lead.",
    "blue": "Blue Team perspective: how segmentation, firewall policy, logging and monitoring hold up under the same model.",
}


class AnalysisView(QWidget):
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
        lay = vbox((24, 18, 24, 24), 12)
        page.setLayout(lay)

        lay.addWidget(PageHeader("NETFORGE / ANALYSIS", "Security Analysis",
                                 "Run the analysis engine on the current topology. Both perspectives use the same "
                                 "network model, flows and findings; they differ in what they show."))

        # -- action row --------------------------------------------------------
        row = hbox((0, 0, 0, 0), 8)
        self.red_btn = button("Red Team", checkable=True)
        self.red_btn.setProperty("seg", "first")
        self.red_btn.clicked.connect(lambda: self._choose_mode("red"))
        self.blue_btn = button("Blue Team", checkable=True)
        self.blue_btn.setProperty("seg", "last")
        self.blue_btn.clicked.connect(lambda: self._choose_mode("blue"))
        row.addWidget(self.red_btn)
        row.addWidget(self.blue_btn)
        row.addSpacing(8)
        self.run_btn = button("Run analysis", variant="primary", icon="analysis")
        self.run_btn.clicked.connect(lambda: self.controller.run_analysis())
        row.addWidget(self.run_btn)
        self.baseline_btn = button("Set baseline", variant="ghost", icon="target",
                                   tooltip="Capture the current analysis as the baseline for what-if comparisons")
        self.baseline_btn.clicked.connect(lambda: self.controller.set_baseline())
        row.addWidget(self.baseline_btn)
        self.clear_baseline_btn = button("Clear baseline", variant="ghost")
        self.clear_baseline_btn.clicked.connect(lambda: self.controller.clear_baseline())
        row.addWidget(self.clear_baseline_btn)
        self.req_btn = button("Requirements", variant="ghost", icon="check",
                              tooltip="Edit the legitimate connectivity flows protected by what-if analysis")
        self.req_btn.clicked.connect(lambda: self.controller.edit_requirements())
        row.addWidget(self.req_btn)
        row.addStretch(1)
        self.last_label = make_label("", font=theme.ui_font(10, "regular", mono=True), muted=True)
        row.addWidget(self.last_label)
        lay.addLayout(row)

        # -- saved baselines row -----------------------------------------------
        brow = hbox((0, 0, 0, 0), 8)
        brow.addWidget(section_label("Saved baselines"))
        self.saved_combo = QComboBox()
        self.saved_combo.setMinimumWidth(250)
        self.saved_combo.setMaximumWidth(400)
        self.saved_combo.currentIndexChanged.connect(self._update_saved_buttons)
        brow.addWidget(self.saved_combo)
        self.use_saved_btn = button("Use as baseline", variant="ghost", icon="target",
                                    tooltip="Load the selected saved baseline for the what-if comparison")
        self.use_saved_btn.clicked.connect(self._use_saved)
        brow.addWidget(self.use_saved_btn)
        self.delete_saved_btn = button("Delete", variant="ghost", icon="trash",
                                       tooltip="Delete the selected saved baseline")
        self.delete_saved_btn.clicked.connect(self._delete_saved)
        brow.addWidget(self.delete_saved_btn)
        self.save_baseline_btn = button("Save baseline …", variant="ghost", icon="save",
                                        tooltip="Store the captured baseline under a name in the local database")
        self.save_baseline_btn.clicked.connect(self._save_baseline)
        brow.addWidget(self.save_baseline_btn)
        brow.addStretch(1)
        lay.addLayout(brow)

        # -- posture + metrics ---------------------------------------------------
        mid = hbox((0, 0, 0, 0), 14)

        posture_card = QFrame()
        posture_card.setObjectName("card")
        pl = hbox((18, 16, 18, 16), 16)
        posture_card.setLayout(pl)
        self.gauge = PostureGauge()
        pl.addWidget(self.gauge, alignment=Qt.AlignmentFlag.AlignTop)
        pv = vbox((0, 0, 0, 0), 5)
        self.mode_title = make_label("RED TEAM POSTURE", font=theme.ui_font(11, "demibold", letter_spacing=1.8), gold=True)
        self.posture_summary = make_label("", font=theme.ui_font(15, "demibold"), wrap=True)
        self.posture_desc = make_label("", muted=True, wrap=True, font=theme.ui_font(12))
        self.stale_label = make_label("", wrap=True, font=theme.ui_font(11))
        self.stale_label.setStyleSheet(f"color: {theme.WARN};")
        pv.addWidget(self.mode_title)
        pv.addWidget(self.posture_summary)
        pv.addWidget(self.posture_desc)
        pv.addWidget(self.stale_label)
        pv.addStretch(1)
        pl.addLayout(pv, 1)
        mid.addWidget(posture_card, 5)

        metrics_card = QFrame()
        metrics_card.setObjectName("card")
        ml = vbox((18, 16, 18, 16), 8)
        metrics_card.setLayout(ml)
        ml.addWidget(section_label("Key metrics"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)
        self.metric_tiles: list[StatTile] = []
        for i in range(8):
            tile = StatTile("Metric", "—", "")
            self.metric_tiles.append(tile)
            grid.addWidget(tile, i // 4, i % 4)
        ml.addLayout(grid)
        ml.addStretch(1)
        mid.addWidget(metrics_card, 7)
        lay.addLayout(mid)

        # -- what-if -------------------------------------------------------------
        wcard = QFrame()
        wcard.setObjectName("card")
        wl = vbox((18, 16, 18, 16), 8)
        wcard.setLayout(wl)
        wh = hbox((0, 0, 0, 0), 8)
        wh.addWidget(section_label("What-if comparison"))
        wh.addStretch(1)
        self.whatif_meta = make_label("", font=theme.ui_font(10, "regular", mono=True), muted=True)
        wh.addWidget(self.whatif_meta)
        wl.addLayout(wh)
        self.whatif_box = vbox((0, 0, 0, 0), 8)
        wl.addLayout(self.whatif_box)
        lay.addWidget(wcard)

        # -- findings preview ------------------------------------------------------
        fcard = QFrame()
        fcard.setObjectName("card")
        fl = vbox((18, 16, 18, 16), 8)
        fcard.setLayout(fl)
        fh = hbox((0, 0, 0, 0), 8)
        self.findings_title = section_label("Findings in this perspective")
        fh.addWidget(self.findings_title)
        fh.addStretch(1)
        open_all = button("Open Findings →", variant="link")
        open_all.clicked.connect(lambda: self.controller.set_view("findings"))
        fh.addWidget(open_all)
        fl.addLayout(fh)
        self.findings_box = vbox((0, 0, 0, 0), 6)
        fl.addLayout(self.findings_box)
        lay.addWidget(fcard)
        lay.addStretch(1)

    # -- actions -------------------------------------------------------------

    def _choose_mode(self, mode: str) -> None:
        self.controller.set_mode(mode)
        self.refresh()

    # -- saved baselines ---------------------------------------------------------

    def _update_saved_buttons(self, *_args) -> None:
        has = bool(self.saved_combo.currentData())
        self.use_saved_btn.setEnabled(has)
        self.delete_saved_btn.setEnabled(has)

    def _refresh_saved(self) -> None:
        c = self.controller
        entries = []
        if c.store is not None and c.project_id:
            try:
                entries = c.store.list_baselines(c.project_id)
            except Exception:  # noqa: BLE001 - storage problems must not break the view
                entries = []
        self.saved_combo.blockSignals(True)
        self.saved_combo.clear()
        if c.store is None:
            self.saved_combo.addItem("Local database unavailable", "")
        elif not c.project_id:
            self.saved_combo.addItem("Save the project to store baselines", "")
        elif not entries:
            self.saved_combo.addItem("No saved baselines yet", "")
        else:
            for b in entries:
                self.saved_combo.addItem(f"{b.name}  ·  {b.created_at.replace('T', ' ')[5:16]}", b.id)
                if b.id == c.baseline_id:
                    self.saved_combo.setCurrentIndex(self.saved_combo.count() - 1)
        self.saved_combo.blockSignals(False)
        self._update_saved_buttons()
        self.save_baseline_btn.setEnabled(c.baseline is not None and c.baseline_snapshot is not None)

    def _use_saved(self) -> None:
        bid = self.saved_combo.currentData()
        if bid:
            self.controller.load_saved_baseline(str(bid))

    def _save_baseline(self) -> None:
        c = self.controller
        if c.baseline is None:
            QMessageBox.information(self, "Save baseline", "Capture a baseline with 'Set baseline' first.")
            return
        names: list[str] = []
        if c.store is not None and c.project_id:
            try:
                names = [b.name for b in c.store.list_baselines(c.project_id)]
            except Exception:  # noqa: BLE001
                names = []
        n = 1
        while f"Baseline {n}" in names:
            n += 1
        name, ok = QInputDialog.getText(self, "Save baseline", "Baseline name:", text=f"Baseline {n}")
        if ok and name.strip():
            c.save_baseline(name.strip())

    def _delete_saved(self) -> None:
        bid = self.saved_combo.currentData()
        if not bid:
            return
        label = self.saved_combo.currentText().split("  ·  ")[0]
        ans = QMessageBox.question(
            self,
            "Delete saved baseline",
            f"Delete the saved baseline '{label}'?\nThis cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            self.controller.delete_saved_baseline(str(bid))

    # -- refresh -------------------------------------------------------------

    def refresh(self) -> None:
        c = self.controller
        mode = c.mode
        self.red_btn.setChecked(mode == "red")
        self.blue_btn.setChecked(mode == "blue")
        self.mode_title.setText("RED TEAM POSTURE" if mode == "red" else "BLUE TEAM POSTURE")
        self.posture_desc.setText(_MODE_TEXT[mode])
        self.baseline_btn.setVisible(c.baseline is None)
        self.clear_baseline_btn.setVisible(c.baseline is not None)
        self._refresh_saved()
        bundle: AnalysisBundle | None = c.analysis

        if bundle is None:
            self.gauge.set_value(100, "A")
            self.posture_summary.setText("Not analyzed yet")
            self.posture_desc.setText(_MODE_TEXT[mode] + "  Run the analysis to score this topology.")
            self.stale_label.setText("")
            self.last_label.setText("no analysis yet")
            for tile in self.metric_tiles:
                tile.set_label("Metric")
                tile.set("—", "")
            clear_layout(self.findings_box)
            self.findings_box.addWidget(make_label("No analysis results yet. Run the analysis to see findings.",
                                                   muted=True, wrap=True, font=theme.ui_font(12)))
        else:
            score, grade = bundle.posture_for(mode)
            self.gauge.set_value(score, grade, "Red" if mode == "red" else "Blue")
            findings = bundle.findings_for(mode)
            counts: dict[str, int] = {}
            for f in findings:
                counts[f.severity] = counts.get(f.severity, 0) + 1
            dist = ", ".join(f"{counts.get(s, 0)} {s}" for s in SEVERITY_ORDER if counts.get(s, 0)) or "no findings"
            self.posture_summary.setText(f"Grade {grade} · {len(findings)} finding(s): {dist}")
            self.last_label.setText(f"analyzed {bundle.generated_at.replace('T', ' ')}")
            self.stale_label.setText(
                "The topology changed after this analysis. Run the analysis again to refresh the results."
                if c.analysis_stale else ""
            )
            metrics = bundle.metrics_for(mode)
            tiles = _red_tiles(metrics) if mode == "red" else _blue_tiles(metrics)
            for tile, (label, value, sub) in zip(self.metric_tiles, tiles):
                tile.set_label(label)
                tile.set(value, sub)

            clear_layout(self.findings_box)
            if not findings:
                self.findings_box.addWidget(make_label(
                    "No findings in this perspective. The modelled configuration passed every check in this version.",
                    muted=True, wrap=True, font=theme.ui_font(12)))
            for f in findings[:6]:
                row = hbox((0, 0, 0, 0), 8)
                row.addWidget(SeverityBadge(f.severity, compact=True))
                link = QPushButton(f.title if len(f.title) <= 78 else f.title[:75] + "…")
                link.setProperty("variant", "link")
                link.setCursor(Qt.CursorShape.PointingHandCursor)
                link.setToolTip(f.title)
                link.clicked.connect(lambda checked=False, fid=f.id: self.controller.open_finding(fid))
                row.addWidget(link, 1)
                row.addWidget(make_label(f.category, font=theme.ui_font(10), muted=True))
                row.addWidget(make_label(str(f.risk_score), font=theme.ui_font(11, "demibold", mono=True)))
                self.findings_box.addLayout(row)
            if len(findings) > 6:
                self.findings_box.addWidget(make_label(f"+ {len(findings) - 6} more finding(s) in the Findings view.",
                                                       muted=True, font=theme.ui_font(11)))

        self._render_whatif(bundle, mode)

    def _render_whatif(self, bundle: AnalysisBundle | None, mode: str) -> None:
        c = self.controller
        clear_layout(self.whatif_box)
        baseline: AnalysisBundle | None = c.baseline
        if baseline is None:
            self.whatif_meta.setText("")
            self.whatif_box.addWidget(make_label(
                "No baseline captured yet. Click 'Set baseline' to store the current posture, or load a saved baseline "
                "and click 'Use as baseline'. Then change firewall rules, segmentation or device configuration, run the "
                "analysis again, and the differences appear here: resolved and introduced findings, paths that opened or "
                "closed, and legitimate flows that broke.",
                muted=True, wrap=True, font=theme.ui_font(12)))
            return
        base_name = c.baseline_name or "captured"
        when = c.baseline_created_at or baseline.generated_at
        self.whatif_meta.setText(f'baseline "{base_name}" · {when.replace("T", " ")}')
        if bundle is None:
            self.whatif_box.addWidget(make_label("Run the analysis to compare the current topology with the baseline.",
                                                 muted=True, wrap=True, font=theme.ui_font(12)))
            return
        if baseline is bundle:
            self.whatif_box.addWidget(make_label(
                f"Baseline is the current analysis ({len(baseline.findings_for(mode))} finding(s) in this perspective). "
                "Change firewall rules, segmentation or device configuration, then run the analysis again.",
                muted=True, wrap=True, font=theme.ui_font(12)))
            return

        diff: WhatIfDiff = compare_bundles(baseline, bundle, mode)
        delta = diff.posture_delta
        sign = "+" if delta > 0 else ""
        tone = theme.OK if delta > 0 else (theme.DANGER if delta < 0 else theme.MUTED)
        head = hbox((0, 0, 0, 0), 10)
        head.addWidget(make_label("Posture", font=theme.ui_font(11), muted=True))
        head.addWidget(make_label(f"{diff.posture_before} → {diff.posture_after}  ({sign}{delta})",
                                  font=theme.ui_font(14, "demibold", mono=True)))
        head.addWidget(make_label(f"grade {diff.grade_before} → {diff.grade_after}", font=theme.ui_font(11, mono=True), muted=True))
        head.addStretch(1)
        sev_parts = []
        for sev in SEVERITY_ORDER:
            b = diff.severity_before.get(sev, 0)
            a = diff.severity_after.get(sev, 0)
            if a != b:
                sev_parts.append(f"{sev} {b}→{a}")
        if sev_parts:
            head.addWidget(make_label("severity: " + ", ".join(sev_parts), font=theme.ui_font(10, "regular", mono=True), muted=True))
        self.whatif_box.addLayout(head)
        self.whatif_box.addWidget(make_label(
            f"Mode: {'Red Team' if mode == 'red' else 'Blue Team'} · resolved {len(diff.resolved)} · introduced "
            f"{len(diff.introduced)} · changed {len(diff.changed)} · unchanged {diff.unchanged}",
            font=theme.ui_font(11), muted=True))

        if not diff.has_changes:
            self.whatif_box.addWidget(make_label(
                "No differences between the baseline and the current analysis for this perspective.",
                muted=True, wrap=True, font=theme.ui_font(12)))
            self._render_connectivity(diff)
            return

        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(12)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)

        # Resolved / introduced findings.
        col_a = vbox((0, 0, 0, 0), 6)
        col_a.addWidget(_mini_title(f"Resolved findings ({len(diff.resolved)})", theme.OK))
        _fill_findings(col_a, diff.resolved, empty="None resolved.")
        col_a.addWidget(_mini_title(f"Introduced findings ({len(diff.introduced)})", theme.DANGER))
        _fill_findings(col_a, diff.introduced, empty="None introduced.")
        grid.addLayout(col_a, 0, 0, Qt.AlignmentFlag.AlignTop)

        # Changed risk + severity.
        col_b = vbox((0, 0, 0, 0), 6)
        col_b.addWidget(_mini_title(f"Changed risk ({len(diff.changed)})", theme.GOLD))
        if not diff.changed:
            col_b.addWidget(make_label("No finding changed its risk score.", faint=True, wrap=True, font=theme.ui_font(11)))
        for ch in diff.changed[:6]:
            row = hbox((0, 0, 0, 0), 6)
            row.addWidget(SeverityBadge(ch["after_severity"], compact=True))
            lbl = make_label(ch["title"], font=theme.ui_font(11), wrap=True)
            row.addWidget(lbl, 1)
            d = ch["delta"]
            dl = make_label(f"{d:+d}", font=theme.ui_font(11, "demibold", mono=True))
            dl.setStyleSheet(f"color: {theme.OK if d < 0 else (theme.DANGER if d > 0 else theme.MUTED)};")
            row.addWidget(dl)
            col_b.addLayout(row)
        if len(diff.changed) > 6:
            col_b.addWidget(make_label(f"+ {len(diff.changed) - 6} more", faint=True, font=theme.ui_font(11)))
        grid.addLayout(col_b, 0, 1, Qt.AlignmentFlag.AlignTop)

        # Flows.
        col_c = vbox((0, 0, 0, 0), 6)
        col_c.addWidget(_mini_title(f"Paths no longer available ({len(diff.no_longer_available)})", theme.OK))
        if not diff.no_longer_available:
            col_c.addWidget(make_label("No previously reachable path was closed.", faint=True, wrap=True, font=theme.ui_font(11)))
        for fl in diff.no_longer_available[:6]:
            col_c.addWidget(make_label(f"✕  {fl['scenario_name']}: {fl['entry_name']} → {fl['target_name']} ({fl['service_label']}/{fl['port']})",
                                       font=theme.ui_font(11), wrap=True))
        if len(diff.no_longer_available) > 6:
            col_c.addWidget(make_label(f"+ {len(diff.no_longer_available) - 6} more", faint=True, font=theme.ui_font(11)))
        col_c.addWidget(_mini_title(f"Newly available paths ({len(diff.newly_available)})", theme.DANGER))
        if not diff.newly_available:
            col_c.addWidget(make_label("No new path became reachable.", faint=True, wrap=True, font=theme.ui_font(11)))
        for fl in diff.newly_available[:6]:
            col_c.addWidget(make_label(f"→  {fl['scenario_name']}: {fl['entry_name']} → {fl['target_name']} ({fl['service_label']}/{fl['port']})",
                                       font=theme.ui_font(11), wrap=True))
        if len(diff.newly_available) > 6:
            col_c.addWidget(make_label(f"+ {len(diff.newly_available) - 6} more", faint=True, font=theme.ui_font(11)))
        grid.addLayout(col_c, 0, 2, Qt.AlignmentFlag.AlignTop)
        self.whatif_box.addLayout(grid)
        self._render_connectivity(diff)

    def _render_connectivity(self, diff: WhatIfDiff) -> None:
        total = len(diff.satisfied_requirements) + len(diff.unsatisfied_requirements)
        row = hbox((0, 0, 0, 0), 10)
        row.addWidget(_mini_title("Legitimate connectivity", theme.GOLD))
        row.addWidget(make_label(f"{len(diff.satisfied_requirements)} of {total} requirement(s) satisfied",
                                 font=theme.ui_font(11), muted=True))
        row.addStretch(1)
        self.whatif_box.addLayout(row)
        if diff.broken_requirements:
            for r in diff.broken_requirements:
                lbl = make_label(
                    f"BROKEN  {r['name']}: {r['source_name']} → {r['destination_name']} ({r.get('service_label', r['service'])}) — {r['detail']}",
                    font=theme.ui_font(11), wrap=True)
                lbl.setStyleSheet(f"color: {theme.DANGER};")
                self.whatif_box.addWidget(lbl)
        if diff.restored_requirements:
            for r in diff.restored_requirements:
                lbl = make_label(
                    f"RESTORED  {r['name']}: {r['source_name']} → {r['destination_name']} ({r.get('service_label', r['service'])})",
                    font=theme.ui_font(11), wrap=True)
                lbl.setStyleSheet(f"color: {theme.OK};")
                self.whatif_box.addWidget(lbl)
        if not diff.broken_requirements and not diff.restored_requirements:
            self.whatif_box.addWidget(make_label("No required flow changed its status.", faint=True, font=theme.ui_font(11)))
        elif not diff.broken_requirements:
            self.whatif_box.addWidget(make_label("No required flow was broken by the change.", faint=True, font=theme.ui_font(11)))


def _mini_title(text: str, color: str) -> QLabel:
    lbl = make_label(text.upper(), font=theme.ui_font(10, "demibold", letter_spacing=1.4))
    lbl.setStyleSheet(f"color: {color};")
    return lbl


def _fill_findings(layout: QVBoxLayout, findings, empty: str) -> None:
    if not findings:
        layout.addWidget(make_label(empty, faint=True, wrap=True, font=theme.ui_font(11)))
        return
    for f in findings[:5]:
        row = hbox((0, 0, 0, 0), 6)
        row.addWidget(SeverityBadge(f.severity, compact=True))
        row.addWidget(make_label(f.title, font=theme.ui_font(11), wrap=True), 1)
        row.addWidget(make_label(str(f.risk_score), font=theme.ui_font(11, "demibold", mono=True), muted=True))
        layout.addLayout(row)
    if len(findings) > 5:
        layout.addWidget(make_label(f"+ {len(findings) - 5} more", faint=True, font=theme.ui_font(11)))


def _pct(value: float) -> str:
    return f"{int(round(float(value) * 100))}%"


def _red_tiles(m: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [
        ("Exposure", str(m.get("public_services_reachable", 0)),
         f"public service(s) reachable from {m.get('untrusted_entry_count', 0)} untrusted entry device(s)"),
        ("Public hosts", str(m.get("public_targets_exposed", 0)), "with reachable public services"),
        ("Lateral", str(m.get("lateral_paths", 0)), f"path(s) to {m.get('lateral_target_devices', 0)} internal device(s)"),
        ("Ransomware", str(m.get("ransomware_paths", 0)), "SMB/RDP reachable from workstations"),
        ("Exfiltration", str(m.get("exfil_paths", 0)), f"{m.get('exfil_source_devices', 0)} server(s) with egress"),
        ("Management", str(m.get("mgmt_paths", 0)), f"{m.get('mgmt_target_devices', 0)} target device(s)"),
        ("Attack paths", str(m.get("total_attack_paths", 0)), f"of {m.get('flows_checked', 0)} flows checked"),
        ("Detected", str(m.get("detected_paths", 0)),
         f"{_pct(m.get('detection_rate', 0))} of reachable paths detected"),
    ]


def _blue_tiles(m: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [
        ("Default deny", f"{m.get('firewalls_default_deny', 0)} / {m.get('firewalls', 0)}",
         "firewall(s) deny by default"),
        ("Broad rules", str(m.get("rules_overpermissive", 0)), f"of {m.get('rules_total', 0)} enabled rules"),
        ("No-log rules", str(m.get("rules_unlogged", 0)), f"{m.get('rules_logged', 0)} rule(s) log traffic"),
        ("IDS sensors", str(m.get("ids_sensors", 0)), f"{m.get('monitored_domains', 0)} monitored L2 domain(s)"),
        ("Blocked", str(m.get("flows_blocked", 0)), f"of {m.get('flows_checked', 0)} flows checked"),
        ("Detection", _pct(m.get("detection_rate", 0)),
         f"{m.get('allowed_detected', 0)} of {m.get('allowed_logged', 0) + m.get('allowed_undetected', 0)} allowed flows detected"),
        ("Inspection", f"{m.get('firewalls_with_inspection', 0)} / {m.get('firewalls', 0)}", "firewall(s) with inspection"),
        ("Req. flows", f"{m.get('requirements_satisfied', 0)} / {m.get('requirements_total', 0)}", "legitimate flows satisfied"),
    ]
