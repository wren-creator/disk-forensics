"""Read-only confirmation gate. Deliberately not silent, an explicit
checkbox + named confirmation, since this is the chain-of-custody
moment the whole tool exists to document."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox, QLabel, QLineEdit, QPushButton, QVBoxLayout, QWidget,
)


class ConfirmScreen(QWidget):
    def __init__(self, window) -> None:
        super().__init__()
        self.window = window
        self.evidence_id: str | None = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Confirm Read-Only</h3>"))
        self.source_label = QLabel()
        layout.addWidget(self.source_label)

        layout.addWidget(QLabel(
            "This confirms what the OS reports (StorageDevicePolicies\\WriteProtect "
            "on Windows). It is not a substitute for a hardware write-blocker."
        ))

        self.name_field = QLineEdit()
        self.name_field.setPlaceholderText("Investigator name")
        layout.addWidget(self.name_field)

        self.checkbox = QCheckBox("I confirm this device is write-protected")
        self.checkbox.stateChanged.connect(self._update_button)
        layout.addWidget(self.checkbox)

        self.confirm_btn = QPushButton("Confirm & Continue")
        self.confirm_btn.setEnabled(False)
        self.confirm_btn.clicked.connect(self._confirm)
        layout.addWidget(self.confirm_btn)

        back_btn = QPushButton("Back")
        back_btn.clicked.connect(lambda: self.window.show_disk_select())
        layout.addWidget(back_btn)

        self.name_field.textChanged.connect(self._update_button)

    def set_evidence(self, evidence_id: str) -> None:
        self.evidence_id = evidence_id
        case = self.window.app_state.require_case()
        item = case._find_evidence(evidence_id)
        self.source_label.setText(f"{evidence_id}: {item['source_description']}")
        self.name_field.setText(case.data["investigator"])
        self.checkbox.setChecked(False)

    def _update_button(self) -> None:
        self.confirm_btn.setEnabled(bool(self.checkbox.isChecked() and self.name_field.text().strip()))

    def _confirm(self) -> None:
        case = self.window.app_state.require_case()
        case.confirm_read_only(self.evidence_id, self.name_field.text().strip())
        self.window.show_imaging_screen(self.evidence_id)
