"""Reports view: generate, preview and export HTML / JSON / PDF reports."""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QFileDialog, QFrame, QMessageBox, QTextBrowser, QVBoxLayout, QWidget

from ...core.reporting import report_to_preview_html, write_report
from .. import theme
from ..pdf import write_pdf_report
from ..widgets import PageHeader, button, hbox, make_label, section_label, vbox


def _slug(text: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", text.strip()).strip("-")
    return s or "project"


PLACEHOLDER_HTML = (
    "<div style='padding:28px; font-family:sans-serif; color:#55524C;'>"
    "<div style='letter-spacing:3px; font-size:10px; color:#8F7534;'>NETFORGE REPORT</div>"
    "<h2 style='color:#1B1B1D;'>No report generated yet</h2>"
    "<p>Pick a perspective scope and choose <b>Generate report</b>. NETFORGE runs a fresh analysis on the "
    "current topology and builds the report. Use <b>Save HTML</b>, <b>Save JSON</b> or <b>Save PDF</b> to export a copy.</p></div>"
)


class ReportsView(QWidget):
    def __init__(self, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.controller = controller

        outer = vbox((0, 0, 0, 0), 0)
        self.setLayout(outer)
        page = QWidget()
        outer.addWidget(page)
        lay = vbox((24, 18, 24, 18), 12)
        page.setLayout(lay)

        lay.addWidget(PageHeader(
            "NETFORGE / REPORTS", "Reports",
            "Generate a security posture report with topology inventory, findings, severity distribution, simulation "
            "results and remediation recommendations. Export as HTML, JSON or PDF.",
        ))

        body = hbox((0, 0, 0, 0), 14)
        lay.addLayout(body, 1)

        # -- options -----------------------------------------------------------
        opts = QFrame()
        opts.setObjectName("card")
        opts.setFixedWidth(336)
        ol = vbox((16, 14, 16, 16), 8)
        opts.setLayout(ol)
        ol.addWidget(section_label("Report options"))
        ol.addWidget(make_label("Perspective scope", font=theme.ui_font(11), muted=True))
        self.scope_combo = QComboBox()
        self.scope_combo.addItem("Combined (Red + Blue)", "combined")
        self.scope_combo.addItem("Red Team only", "red")
        self.scope_combo.addItem("Blue Team only", "blue")
        ol.addWidget(self.scope_combo)
        ol.addSpacing(4)
        ol.addWidget(section_label("Included sections"))
        for line in [
            "Executive summary and posture grades",
            "Severity distribution and top findings",
            "Topology inventory: zones, devices, links, VLANs, subnets",
            "Findings with evidence, risk scoring and remediation",
            "Simulation results, attack paths and synthetic events",
            "Control validation and connectivity requirements",
            "Prioritised remediation plan and limitations",
        ]:
            ol.addWidget(make_label("·  " + line, wrap=True, font=theme.ui_font(11), muted=True))
        ol.addSpacing(6)
        self.stale_label = make_label("", wrap=True, font=theme.ui_font(11))
        self.stale_label.setStyleSheet(f"color: {theme.WARN};")
        ol.addWidget(self.stale_label)
        self.status_label = make_label("", wrap=True, font=theme.ui_font(11), muted=True)
        ol.addWidget(self.status_label)
        ol.addStretch(1)
        self.generate_btn = button("Generate report", variant="primary", icon="reports")
        self.generate_btn.clicked.connect(self._generate)
        ol.addWidget(self.generate_btn)
        self.save_html_btn = button("Save HTML …", icon="export")
        self.save_html_btn.clicked.connect(lambda: self._save("html"))
        ol.addWidget(self.save_html_btn)
        self.save_json_btn = button("Save JSON …", icon="export")
        self.save_json_btn.clicked.connect(lambda: self._save("json"))
        ol.addWidget(self.save_json_btn)
        self.save_pdf_btn = button("Save PDF …", icon="export")
        self.save_pdf_btn.clicked.connect(lambda: self._save("pdf"))
        ol.addWidget(self.save_pdf_btn)
        body.addWidget(opts)

        # -- preview ------------------------------------------------------------
        preview_card = QFrame()
        preview_card.setObjectName("card")
        pl = vbox((0, 0, 0, 0), 0)
        preview_card.setLayout(pl)
        phead = hbox((14, 10, 14, 10), 8)
        phead.addWidget(section_label("Preview"))
        phead.addStretch(1)
        self.preview_title = make_label("", font=theme.ui_font(10, "regular", mono=True), muted=True)
        phead.addWidget(self.preview_title)
        pl.addLayout(phead)
        self.preview = QTextBrowser()
        self.preview.setOpenExternalLinks(False)
        self.preview.setHtml(PLACEHOLDER_HTML)
        pl.addWidget(self.preview, 1)
        body.addWidget(preview_card, 1)

    # -- actions -------------------------------------------------------------

    def _generate(self) -> None:
        scope = str(self.scope_combo.currentData() or "combined")
        self.status_label.setText("Running a fresh analysis and building the report …")
        self.controller.generate_report(scope)

    def _save(self, fmt: str) -> None:
        report = self.controller.report
        if report is None:
            QMessageBox.information(self, "No report yet", "Generate a report first. Then you can save it.")
            return
        name = _slug(report["project"]["name"])
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        default = str(Path.home() / f"NETFORGE_{name}_{stamp}.{fmt}")
        flt = {"html": "HTML report (*.html)", "json": "JSON report (*.json)", "pdf": "PDF report (*.pdf)"}[fmt]
        path, _ = QFileDialog.getSaveFileName(self, f"Save {fmt.upper()} report", default, flt)
        if not path:
            return
        if not path.lower().endswith("." + fmt):
            path += "." + fmt
        try:
            target = write_pdf_report(report, path) if fmt == "pdf" else write_report(report, path)
        except (OSError, ValueError, RuntimeError) as exc:
            QMessageBox.warning(self, "Could not save report", str(exc))
            self.status_label.setText(f"Save failed: {exc}")
            return
        self.status_label.setText(f"Saved {fmt.upper()} report to {target}")
        self.controller.logger.info("Saved %s report to %s", fmt.upper(), target)

    # -- state ---------------------------------------------------------------

    def show_report(self, report: dict) -> None:
        self.preview.setHtml(report_to_preview_html(report))
        self.preview.verticalScrollBar().setValue(0)
        meta = report["report"]
        self.preview_title.setText(
            f"{report['project']['name']}  ·  {meta['scope_label']}  ·  {len(report['findings'])} finding(s)"
        )
        self.status_label.setText(
            f"Report generated at {meta['generated_at'].replace('T', ' ')} · {len(report['findings'])} finding(s)."
        )

    def refresh(self) -> None:
        c = self.controller
        has_report = c.report is not None
        self.save_html_btn.setEnabled(has_report)
        self.save_json_btn.setEnabled(has_report)
        self.save_pdf_btn.setEnabled(has_report)
        if c.analysis is None or c.analysis_stale:
            self.stale_label.setText(
                "The analysis is missing or older than the current topology. Generate a report to run a fresh analysis."
            )
        else:
            self.stale_label.setText(
                f"Analysis is current ({c.analysis.generated_at.replace('T', ' ')}). The report will include all "
                "model changes made after the last analysis."
            )
        if c.report is not None:
            if not self.preview_title.text():
                self.show_report(c.report)
        else:
            self.preview_title.setText("")
            self.preview.setHtml(PLACEHOLDER_HTML)
            self.status_label.setText("")
