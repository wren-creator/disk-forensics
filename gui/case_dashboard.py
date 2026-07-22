"""Case home screen: evidence items, audit log, add-evidence entry point,
close-case entry point. This is where every screen returns to."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QListWidget, QMessageBox, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from core.report import generate_html_report

SEALS_DIR = Path(__file__).parent.parent / "seals"


class CaseDashboard(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window

        layout = QVBoxLayout(self)
        self.header = QLabel()
        layout.addWidget(self.header)

        layout.addWidget(QLabel("<b>Evidence</b>"))
        self.evidence_table = QTableWidget(0, 5)
        self.evidence_table.setHorizontalHeaderLabels(
            ["ID", "Source", "Read-Only Confirmed", "Imaged", "SHA-256"]
        )
        layout.addWidget(self.evidence_table)

        btn_row = QHBoxLayout()
        add_btn = QPushButton("Add Evidence")
        add_btn.clicked.connect(lambda: self.window.show_disk_select())
        btn_row.addWidget(add_btn)

        close_btn = QPushButton("Close Case")
        close_btn.clicked.connect(self._close_case)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

        layout.addWidget(QLabel("<b>Audit Log</b>"))
        self.audit_list = QListWidget()
        layout.addWidget(self.audit_list)

    def refresh(self) -> None:
        case = self.window.app_state.require_case()
        d = case.data
        signed = "yes" if d.get("investigator_public_key") else "no"
        self.header.setText(
            f"<h3>{d['case_id']}</h3>Investigator: {d['investigator']}<br>"
            f"Created: {d['created_at']}<br>Signed: {signed}"
        )

        items = d["evidence_items"]
        self.evidence_table.setRowCount(len(items))
        for row, item in enumerate(items):
            self.evidence_table.setItem(row, 0, QTableWidgetItem(item["evidence_id"]))
            self.evidence_table.setItem(row, 1, QTableWidgetItem(item["source_description"]))
            self.evidence_table.setItem(row, 2, QTableWidgetItem("yes" if item["write_block_confirmed_at"] else "no"))
            self.evidence_table.setItem(row, 3, QTableWidgetItem("yes" if item["imaging_completed_at"] else "no"))
            self.evidence_table.setItem(row, 4, QTableWidgetItem((item["image_sha256"] or "")[:16]))

        self.audit_list.clear()
        for entry in reversed(d["audit_log"]):
            self.audit_list.addItem(f"{entry['timestamp']}  {entry['action']}  {entry['detail']}")

    def _close_case(self) -> None:
        case = self.window.app_state.require_case()
        confirm = QMessageBox.question(
            self, "Close Case",
            "Sealing the case locks in the evidence tree hash and cannot be undone in this session. Continue?",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return

        SEALS_DIR.mkdir(parents=True, exist_ok=True)
        seal_path = case.close_case(SEALS_DIR)
        report_path = generate_html_report(case, seal_path)

        QMessageBox.information(
            self, "Case Closed",
            f"Seal written to:\n{seal_path}\n\nReport written to:\n{report_path}",
        )
        self.window.app_state.current_case = None
        self.window.show_no_case()
