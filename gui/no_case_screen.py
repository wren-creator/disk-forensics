"""Forced first screen: nothing else is reachable until a case exists."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog, QInputDialog, QLabel, QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from core.case import Case

CASES_DIR = Path(__file__).parent.parent / "cases"


class NoCaseScreen(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h2>Disk-Forensics</h2>"))
        layout.addWidget(QLabel("Open or create a case to begin. Nothing runs without one."))

        new_btn = QPushButton("New Case")
        new_btn.clicked.connect(self._new_case)
        layout.addWidget(new_btn)

        open_btn = QPushButton("Open Case")
        open_btn.clicked.connect(self._open_case)
        layout.addWidget(open_btn)

        layout.addStretch()

    def _new_case(self) -> None:
        case_name, ok = QInputDialog.getText(self, "New Case", "Case name:")
        if not ok or not case_name.strip():
            return
        investigator, ok = QInputDialog.getText(self, "New Case", "Investigator name:")
        if not ok or not investigator.strip():
            return

        CASES_DIR.mkdir(parents=True, exist_ok=True)
        case = self.window.app_state.open_new_case(CASES_DIR, case_name.strip(), investigator.strip())
        self.window.show_dashboard()

    def _open_case(self) -> None:
        case_dir = QFileDialog.getExistingDirectory(self, "Open Case", str(CASES_DIR))
        if not case_dir:
            return
        try:
            self.window.app_state.open_existing_case(Path(case_dir))
        except (FileNotFoundError, ValueError) as e:
            QMessageBox.critical(self, "Cannot open case", str(e))
            return
        self.window.show_dashboard()
