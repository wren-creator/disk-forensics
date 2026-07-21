"""Restore screen: pick recovered files, pick a destination, restore.

Actual byte-level extraction depends on core.analyzer exposing more than
metadata (it currently only returns RecoveredFile records, no handle to
pull bytes from), so that part is a TODO tied to the analyzer stub.
What's real here: the session-folder convention, the audit logging via
case.record_restore(), and the destination picker.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog, QLabel, QListWidget, QListWidgetItem, QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from core.analyzer import RecoveredFile


class RestoreScreen(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window
        self.evidence_id: str | None = None
        self.dest_dir: Path | None = None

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

        back_to_dashboard = QPushButton("Back to Case Dashboard")
        back_to_dashboard.clicked.connect(lambda: self.window.show_dashboard())
        layout.addWidget(back_to_dashboard)

    def set_evidence(self, evidence_id: str, results: list[RecoveredFile]) -> None:
        self.evidence_id = evidence_id
        self.dest_dir = None
        self.dest_label.setText("No destination selected")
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
        session_dir = self.dest_dir / f"{case.data['case_name']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        selected = [
            self.list_widget.item(i) for i in range(self.list_widget.count())
            if self.list_widget.item(i).checkState() == Qt.CheckState.Checked
        ]
        if not selected:
            QMessageBox.warning(self, "Nothing selected", "Check at least one file to restore.")
            return

        session_dir.mkdir(parents=True, exist_ok=True)
        for item in selected:
            recovered: RecoveredFile = item.data(Qt.ItemDataRole.UserRole)
            dest_path = session_dir / recovered.name
            # TODO: pull actual bytes once core.analyzer exposes extraction,
            # not just metadata. Logging the intent now either way, the
            # audit trail is the part that can't wait on that.
            case.record_restore(self.evidence_id, recovered.name, str(dest_path), case.data["investigator"])

        QMessageBox.information(self, "Restore Logged", f"Logged {len(selected)} file(s) to {session_dir}")
        self.window.show_dashboard()
