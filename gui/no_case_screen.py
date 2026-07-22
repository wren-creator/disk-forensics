"""Forced first screen: nothing else is reachable until a case exists."""
from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog, QInputDialog, QLabel, QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from core.case import Case
from core.signing import generate_investigator_key

CASES_DIR = Path(__file__).parent.parent / "cases"
KEYS_DIR = Path(__file__).parent.parent / "keys"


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

        private_key_path = self._offer_signing(investigator.strip())

        CASES_DIR.mkdir(parents=True, exist_ok=True)
        case = self.window.app_state.open_new_case(
            CASES_DIR, case_name.strip(), investigator.strip(), private_key_path=private_key_path,
        )
        self.window.show_dashboard()

    def _open_case(self) -> None:
        case_dir = QFileDialog.getExistingDirectory(self, "Open Case", str(CASES_DIR))
        if not case_dir:
            return

        private_key_path = None
        if self._case_is_signed(Path(case_dir)):
            key_path, _ = QFileDialog.getOpenFileName(
                self, "This case is signed, select the investigator private key to keep signing new entries",
                str(KEYS_DIR), "PEM Files (*.pem)",
            )
            if key_path:
                private_key_path = Path(key_path)
            # Skipping is allowed: verify_audit_chain() only needs the
            # PUBLIC key, already embedded in case.json, so the case still
            # opens and verifies read-only, it just can't accept new
            # entries until reopened with the key.

        try:
            self.window.app_state.open_existing_case(Path(case_dir), private_key_path=private_key_path)
        except (FileNotFoundError, ValueError) as e:
            QMessageBox.critical(self, "Cannot open case", str(e))
            return
        self.window.show_dashboard()

    @staticmethod
    def _case_is_signed(case_dir: Path) -> bool:
        manifest = case_dir / Case.MANIFEST_NAME
        try:
            return json.loads(manifest.read_text()).get("investigator_public_key") is not None
        except (OSError, json.JSONDecodeError):
            return False

    def _offer_signing(self, investigator: str) -> Path | None:
        """Optional investigator-key flow: declining leaves the case
        exactly as before this feature existed, unsigned, hash-chain only.
        An investigator reuses the same key across every case they open,
        so this tries "use an existing key" first and only falls back to
        generating a new one if they don't have one yet."""
        sign = QMessageBox.question(
            self, "Sign This Case",
            "Sign the audit log and seal with an investigator key?\n\n"
            "Recommended: closes a gap a hash chain alone leaves, a full "
            "rewrite-and-recompute of case.json can't be forged without "
            "the key. Requires keeping the private key file safe and "
            "separate from the case folder.",
        )
        if sign != QMessageBox.StandardButton.Yes:
            return None

        key_path, _ = QFileDialog.getOpenFileName(
            self, "Select your existing investigator key, or Cancel to generate a new one",
            str(KEYS_DIR), "PEM Files (*.pem)",
        )
        if key_path:
            return Path(key_path)
        return self._generate_key(investigator)

    def _generate_key(self, investigator: str) -> Path | None:
        key_dir = QFileDialog.getExistingDirectory(
            self, "Choose a folder for the new investigator key (keep it safe, separate from case files)",
            str(KEYS_DIR),
        )
        if not key_dir:
            return None
        try:
            private_path, public_path = generate_investigator_key(Path(key_dir), investigator)
        except FileExistsError as e:
            QMessageBox.critical(self, "Key Already Exists", str(e))
            return None

        QMessageBox.information(
            self, "Investigator Key Generated",
            f"Private key, keep this safe, never store it in a case folder:\n{private_path}\n\n"
            f"Public key, safe to share, used to verify signatures:\n{public_path}",
        )
        return private_path
