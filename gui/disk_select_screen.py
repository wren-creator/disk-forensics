"""Disk selection: lists physical disks via WMI on Windows. On any other
platform (or if enumeration fails for another reason) falls back to a
manual entry form, this keeps the rest of the pipeline testable off
Windows and covers real edge cases where a device isn't WMI-visible."""
from __future__ import annotations

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from core.disk_enum import list_disks


class DiskSelectScreen(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window
        self._disks = []

        self.layout_ = QVBoxLayout(self)
        self.layout_.addWidget(QLabel("<h3>Select Evidence Source</h3>"))

        self.status_label = QLabel()
        self.layout_.addWidget(self.status_label)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Device", "Model", "Serial", "Size", "Media Type"])
        self.layout_.addWidget(self.table)

        self.select_btn = QPushButton("Use Selected Disk")
        self.select_btn.clicked.connect(self._use_selected)
        self.layout_.addWidget(self.select_btn)

        self.layout_.addWidget(QLabel("<b>Manual entry</b> (used when disk enumeration isn't available)"))
        manual_row = QHBoxLayout()
        self.source_desc = QLineEdit()
        self.source_desc.setPlaceholderText("Source description, e.g. Seagate 1TB, S/N XXXX")
        manual_row.addWidget(self.source_desc)
        self.connector = QLineEdit()
        self.connector.setPlaceholderText("Connector, e.g. USB 3.0")
        manual_row.addWidget(self.connector)
        self.layout_.addLayout(manual_row)

        manual_btn = QPushButton("Add Evidence Manually")
        manual_btn.clicked.connect(self._add_manual)
        self.layout_.addWidget(manual_btn)

        back_btn = QPushButton("Back")
        back_btn.clicked.connect(lambda: self.window.show_dashboard())
        self.layout_.addWidget(back_btn)

    def refresh(self) -> None:
        try:
            self._disks = list_disks()
        except NotImplementedError as e:
            self._disks = []
            self.table.setRowCount(0)
            self.select_btn.setEnabled(False)
            self.status_label.setText(str(e))
            return

        self.select_btn.setEnabled(True)
        self.status_label.setText("")
        self.table.setRowCount(len(self._disks))
        for row, disk in enumerate(self._disks):
            self.table.setItem(row, 0, QTableWidgetItem(disk.device_id))
            model_item = QTableWidgetItem(disk.model)
            if disk.is_internal:
                model_item.setForeground(QColor("red"))
                model_item.setText(f"⚠ {disk.model} (internal)")
            self.table.setItem(row, 1, model_item)
            self.table.setItem(row, 2, QTableWidgetItem(disk.serial))
            self.table.setItem(row, 3, QTableWidgetItem(f"{disk.size_bytes:,} bytes"))
            self.table.setItem(row, 4, QTableWidgetItem(disk.media_type))

    def _use_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._disks):
            QMessageBox.warning(self, "No selection", "Select a disk first.")
            return
        disk = self._disks[row]
        if disk.is_internal:
            confirm = QMessageBox.question(
                self, "Internal disk selected",
                f"{disk.model} looks like an internal/system disk, not removable evidence media. Continue anyway?",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return

        case = self.window.app_state.require_case()
        evidence_id = case.add_evidence(f"{disk.model}, S/N {disk.serial}", disk.media_type)
        self.window.show_confirm_screen(evidence_id)

    def _add_manual(self) -> None:
        desc = self.source_desc.text().strip()
        connector = self.connector.text().strip()
        if not desc:
            QMessageBox.warning(self, "Missing description", "Enter a source description first.")
            return
        case = self.window.app_state.require_case()
        evidence_id = case.add_evidence(desc, connector or "unknown")
        self.source_desc.clear()
        self.connector.clear()
        self.window.show_confirm_screen(evidence_id)
