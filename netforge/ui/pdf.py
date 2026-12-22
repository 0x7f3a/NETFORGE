"""PDF export for NETFORGE reports.

Qt-based on purpose: the pure-Python core stays free of Qt imports, while the
desktop application renders the report with QTextDocument and QPdfWriter.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import QMarginsF, QSizeF
from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

from ..core.reporting import report_to_preview_html


def write_pdf_report(report: dict[str, Any], path: str | Path) -> Path:
    """Write *report* to an A4 PDF file.  Requires a running QGuiApplication."""
    target = Path(path).expanduser()
    if target.suffix.lower() != ".pdf":
        raise ValueError("Report file name must end with .pdf")
    target.parent.mkdir(parents=True, exist_ok=True)
    writer = QPdfWriter(str(target))
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(10, 10, 10, 10), QPageLayout.Unit.Millimeter)
    writer.setResolution(120)
    writer.setTitle(f"NETFORGE report — {report['project']['name']}")
    writer.setCreator("NETFORGE")
    doc = QTextDocument()
    doc.setDocumentMargin(0)
    doc.setHtml(report_to_preview_html(report))
    doc.setPageSize(QSizeF(writer.width(), writer.height()))
    doc.print_(writer)
    del writer  # finalise and close the PDF before checking the output
    if not target.is_file() or target.stat().st_size == 0:
        raise OSError(f"Could not write the PDF file to {target}")
    return target
