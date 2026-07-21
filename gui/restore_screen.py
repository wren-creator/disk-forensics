"""Restore screen: pick recovered files, pick a destination, restore.

Extraction runs in a background QThread, same reasoning as
ImagingWorker/AnalysisWorker: pulling bytes off a large image is slow
enough to freeze the GUI otherwise. Each file gets its own
case.record_restore() entry noting bytes actually recovered vs.
expected, a "restore" of a file whose clusters were overwritten still
gets logged, just with 0 bytes recovered, the attempt itself is part of
the chain of custody.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QFileDialog, QLabel, QListWidget, QListWidgetItem, QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from core.analyzer import RecoveredFile, extract_file
from core.case import Case


class RestoreWorker(QThread):
    file_done = Signal(str, int, int)  # name, bytes_recovered, bytes_expected
    finished_all = Signal()
    failed = Signal(str)

    def __init__(self, image_path: Path, session_dir: Path, items: list[RecoveredFile],
                 case: Case, evidence_id: str, restored_by: str) -> None:
        super().__init__()
        self.image_path = image_path
        self.session_dir = session_dir
        self.items = items
        self.case = case
        self.evidence_id = evidence_id
        self.restored_by = restored_by

    def run(self) -> None:
        try:
            for recovered in self.items:
                dest_path = self.session_dir / recovered.name
                try:
                    bytes_written = extract_file(
                        self.image_path, recovered.inode, dest_path, recovered.size_bytes,
                    )
                except ValueError:
                    bytes_written = 0

                self.case.record_restore(
                    self.evidence_id, recovered.name, str(dest_path), self.restored_by,
                    bytes_recovered=bytes_written, bytes_expected=recovered.size_bytes,
                )
                self.file_done.emit(recovered.name, bytes_written, recovered.size_bytes)
            self.finished_all.emit()
        except Exception as e:  # noqa: BLE001 - surface any failure to the GUI, don't swallow it
            self.failed.emit(str(e))


class RestoreScreen(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window
        self.evidence_id: str | None = None
        self.dest_dir: Path | None = None
        self.worker: RestoreWorker | None = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Restore Files</h3>"))

        self.list_widget = QListWidget()
        layout.addWidget(self.list_widget)

        self.dest_label = QLabel("No destination selected")
        layout.addWidget(self.dest_label)

        choose_btn = QPushButton("Choose Destination")
        choose_btn.clicked.connect(self._choose_dest)
        layout.addWidget(choose_btn)

        self.restore_btn = QPushButton("Restore Selected")
        self.restore_btn.clicked.connect(self._restore)
        layout.addWidget(self.restore_btn)

        self.status_label = QLabel()
        layout.addWidget(self.status_label)

        back_to_dashboard = QPushButton("Back to Case Dashboard")
        back_to_dashboard.clicked.connect(lambda: self.window.show_dashboard())
        layout.addWidget(back_to_dashboard)

    def set_evidence(self, evidence_id: str, results: list[RecoveredFile]) -> None:
        self.evidence_id = evidence_id
        self.dest_dir = None
        self.dest_label.setText("No destination selected")
        self.status_label.setText("")
        self.list_widget.clear()
        for r in results:
            item = QListWidgetItem(f"{r.name} ({r.file_type}, {r.recoverability})")
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
            item.setData(Qt.ItemDataRole.UserRole, r)
            self.list_widget.addItem(item)

    def _choose_dest(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choose Destination")
        if not path:
            return
        self.dest_dir = Path(path)
        self.dest_label.setText(str(self.dest_dir))

    def _restore(self) -> None:
        if self.dest_dir is None:
            QMessageBox.warning(self, "No destination", "Choose a destination first.")
            return

        case = self.window.app_state.require_case()
        item = case._find_evidence(self.evidence_id)
        image_path = Path(item["image_path"])
        session_dir = self.dest_dir / f"{case.data['case_name']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        selected = [
            self.list_widget.item(i) for i in range(self.list_widget.count())
            if self.list_widget.item(i).checkState() == Qt.CheckState.Checked
        ]
        if not selected:
            QMessageBox.warning(self, "Nothing selected", "Check at least one file to restore.")
            return

        session_dir.mkdir(parents=True, exist_ok=True)
        recovered_items = [i.data(Qt.ItemDataRole.UserRole) for i in selected]

        self.restore_btn.setEnabled(False)
        self.status_label.setText(f"Restoring 0/{len(recovered_items)}...")
        self._done_count = 0
        self._total_count = len(recovered_items)

        self.worker = RestoreWorker(
            image_path, session_dir, recovered_items, case, self.evidence_id, case.data["investigator"],
        )
        self.worker.file_done.connect(self._on_file_done)
        self.worker.finished_all.connect(lambda: self._on_all_done(session_dir))
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_file_done(self, name: str, bytes_recovered: int, bytes_expected: int) -> None:
        self._done_count += 1
        status = "full" if bytes_recovered == bytes_expected else ("partial" if bytes_recovered else "failed")
        self.status_label.setText(
            f"Restoring {self._done_count}/{self._total_count}... "
            f"last: {name} ({status}, {bytes_recovered}/{bytes_expected} bytes)"
        )

    def _on_all_done(self, session_dir: Path) -> None:
        self.restore_btn.setEnabled(True)
        QMessageBox.information(self, "Restore Complete", f"Restore finished, see {session_dir}")
        self.window.show_dashboard()

    def _on_failed(self, message: str) -> None:
        self.restore_btn.setEnabled(True)
        QMessageBox.critical(self, "Restore failed", message)
