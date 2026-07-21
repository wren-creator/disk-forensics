"""Analysis screen: walks the image and lists recoverable files. Runs in
a background thread since a real pytsk3 walk over a large image is slow.

If core.analyzer can't make sense of the image (unrecognized filesystem,
read errors) it raises rather than returning a partial/fake result, this
screen shows that as an honest "unavailable" message instead of an empty
table that looks like a clean scan.
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QLabel, QLineEdit, QPushButton, QTableView, QVBoxLayout, QWidget,
)

from core.analyzer import RecoveredFile, analyze_image


class AnalysisWorker(QThread):
    finished_ok = Signal(list)
    failed = Signal(str)

    def __init__(self, image_path: Path) -> None:
        super().__init__()
        self.image_path = image_path

    def run(self) -> None:
        try:
            results = analyze_image(self.image_path)
            self.finished_ok.emit(results)
        except NotImplementedError as e:
            self.failed.emit(str(e))
        except Exception as e:  # noqa: BLE001
            self.failed.emit(str(e))


class AnalysisScreen(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window
        self.evidence_id: str | None = None
        self.results: list[RecoveredFile] = []
        self.worker: AnalysisWorker | None = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Analyze Image</h3>"))

        self.run_btn = QPushButton("Run Analysis")
        self.run_btn.clicked.connect(self._run)
        layout.addWidget(self.run_btn)

        self.status_label = QLabel()
        layout.addWidget(self.status_label)

        self.filter_field = QLineEdit()
        self.filter_field.setPlaceholderText("Filter by filename")
        self.filter_field.textChanged.connect(self._apply_filter)
        layout.addWidget(self.filter_field)

        self.model = QStandardItemModel()
        self.model.setHorizontalHeaderLabels(["Name", "Type", "Size", "Deleted At", "Recoverability"])
        self.table = QTableView()
        self.table.setModel(self.model)
        layout.addWidget(self.table)

        self.continue_btn = QPushButton("Continue to Restore")
        self.continue_btn.setEnabled(False)
        self.continue_btn.clicked.connect(self._continue)
        layout.addWidget(self.continue_btn)

    def set_evidence(self, evidence_id: str) -> None:
        self.evidence_id = evidence_id
        self.results = []
        self.model.setRowCount(0)
        self.status_label.setText("")
        self.continue_btn.setEnabled(False)

    def _run(self) -> None:
        case = self.window.app_state.require_case()
        item = case._find_evidence(self.evidence_id)
        image_path = Path(item["image_path"])
        self.run_btn.setEnabled(False)
        self.status_label.setText("Analyzing...")

        self.worker = AnalysisWorker(image_path)
        self.worker.finished_ok.connect(self._on_finished)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_finished(self, results: list[RecoveredFile]) -> None:
        self.run_btn.setEnabled(True)
        self.results = results
        case = self.window.app_state.require_case()
        case.record_analysis(self.evidence_id, len(results))

        self.model.setRowCount(0)
        for r in results:
            self.model.appendRow([
                QStandardItem(r.name), QStandardItem(r.file_type), QStandardItem(str(r.size_bytes)),
                QStandardItem(r.deleted_at or ""), QStandardItem(r.recoverability),
            ])
        self.status_label.setText(f"{len(results)} files found")
        self.continue_btn.setEnabled(True)

    def _on_failed(self, message: str) -> None:
        self.run_btn.setEnabled(True)
        self.status_label.setText(f"Analysis unavailable: {message}")

    def _apply_filter(self, text: str) -> None:
        text = text.lower()
        for row in range(self.model.rowCount()):
            name = self.model.item(row, 0).text().lower()
            self.table.setRowHidden(row, text not in name)

    def _continue(self) -> None:
        self.window.show_restore_screen(self.evidence_id, self.results)
