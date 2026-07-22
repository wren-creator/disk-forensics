"""Imaging screen: runs the streaming read + hash in a background
QThread so the GUI doesn't freeze on a multi-gigabyte device."""
from __future__ import annotations

import os

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QLabel, QMessageBox, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

from core.imager import ImagingResult, image_device
from core.writers import BaseWriter, E01Writer, RawWriter


class ImagingWorker(QThread):
    progress = Signal(int)
    finished_ok = Signal(object)
    failed = Signal(str)

    def __init__(self, source_path, dest_path, writer: BaseWriter, case, evidence_id) -> None:
        super().__init__()
        self.source_path = source_path
        self.dest_path = dest_path
        self.writer = writer
        self.case = case
        self.evidence_id = evidence_id

    def run(self) -> None:
        try:
            with open(self.source_path, "rb") as source:
                result = image_device(
                    source, self.dest_path, self.writer, self.case, self.evidence_id,
                    progress_cb=self.progress.emit,
                )
            self.finished_ok.emit(result)
        except Exception as e:  # noqa: BLE001 - surface any failure to the GUI, don't swallow it
            self.failed.emit(str(e))


class ImagingScreen(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window
        self.evidence_id: str | None = None
        self.source_path: str | None = None
        self.source_size = 0
        self.worker: ImagingWorker | None = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Create Forensic Image</h3>"))
        layout.addWidget(QLabel(
            "On Windows this reads directly from \\\\.\\PhysicalDriveX. "
            "The file picker here stands in for that on other platforms."
        ))

        layout.addWidget(QLabel("Image format:"))
        self.format_combo = QComboBox()
        self.format_combo.addItem("Raw (.dd) — default", "raw")
        e01_available = E01Writer.is_available()
        self.format_combo.addItem(
            "E01 (experimental)" if e01_available
            else "E01 (experimental, needs ewfacquirestream on PATH)",
            "e01",
        )
        if not e01_available:
            self.format_combo.model().item(1).setEnabled(False)
        layout.addWidget(self.format_combo)

        self.source_label = QLabel("No source selected")
        layout.addWidget(self.source_label)

        choose_btn = QPushButton("Choose Source")
        choose_btn.clicked.connect(self._choose_source)
        layout.addWidget(choose_btn)

        self.progress_bar = QProgressBar()
        layout.addWidget(self.progress_bar)

        self.start_btn = QPushButton("Start Imaging")
        self.start_btn.setEnabled(False)
        self.start_btn.clicked.connect(self._start)
        layout.addWidget(self.start_btn)

        self.result_label = QLabel()
        layout.addWidget(self.result_label)

        self.continue_btn = QPushButton("Continue to Analysis")
        self.continue_btn.setEnabled(False)
        self.continue_btn.clicked.connect(lambda: self.window.show_analysis_screen(self.evidence_id))
        layout.addWidget(self.continue_btn)

    def set_evidence(self, evidence_id: str) -> None:
        self.evidence_id = evidence_id
        self.source_path = None
        self.source_label.setText("No source selected")
        self.start_btn.setEnabled(False)
        self.continue_btn.setEnabled(False)
        self.result_label.setText("")
        self.progress_bar.setValue(0)
        self.format_combo.setCurrentIndex(0)

    def _choose_source(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose Source")
        if not path:
            return
        self.source_path = path
        self.source_size = os.path.getsize(path)
        self.source_label.setText(f"{path} ({self.source_size:,} bytes)")
        self.progress_bar.setRange(0, self.source_size or 0)
        self.start_btn.setEnabled(True)

    def _make_writer(self, case) -> BaseWriter:
        if self.format_combo.currentData() == "e01":
            return E01Writer(case_number=case.data["case_id"], evidence_number=self.evidence_id)
        return RawWriter()

    def _start(self) -> None:
        case = self.window.app_state.require_case()
        writer = self._make_writer(case)
        dest = case.case_dir / "evidence" / f"{self.evidence_id}_drive{writer.extension}"
        self.start_btn.setEnabled(False)

        self.worker = ImagingWorker(self.source_path, dest, writer, case, self.evidence_id)
        self.worker.progress.connect(self.progress_bar.setValue)
        self.worker.finished_ok.connect(self._on_finished)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_finished(self, result: ImagingResult) -> None:
        self.result_label.setText(
            f"Done. SHA-256: {result.sha256}\nBad sectors: {len(result.bad_sectors)}"
        )
        self.continue_btn.setEnabled(True)

    def _on_failed(self, message: str) -> None:
        self.start_btn.setEnabled(True)
        QMessageBox.critical(self, "Imaging failed", message)
