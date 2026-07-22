"""Headless smoke test: drives the actual widget tree (QT_QPA_PLATFORM=
offscreen, set in conftest.py) through open-case -> add evidence
manually -> confirm read-only -> land on imaging screen. Doesn't cover
real disk enumeration, imaging, or analysis, those need a real Windows
host / pytsk3 environment, this only proves the screens wire together
without crashing.
"""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QFileDialog, QInputDialog, QMessageBox

import gui.no_case_screen as no_case_screen
from core.case import Case
from core.signing import generate_investigator_key
from core.writers import E01Writer, RawWriter
from gui.main_window import MainWindow


def test_app_starts_on_no_case_screen(qapp, tmp_path, monkeypatch):
    monkeypatch.setattr(no_case_screen, "CASES_DIR", tmp_path)

    window = MainWindow()
    assert window.stack.currentWidget() is window.no_case_screen


def test_new_case_reaches_dashboard(qapp, tmp_path, monkeypatch):
    monkeypatch.setattr(no_case_screen, "CASES_DIR", tmp_path)

    window = MainWindow()
    case = window.app_state.open_new_case(tmp_path, "Smoke Test Case", "B. Hoff")
    window.show_dashboard()

    assert window.stack.currentWidget() is window.dashboard
    assert case.data["case_name"] == "Smoke Test Case"


def test_manual_evidence_flow_reaches_imaging_screen(qapp, tmp_path):
    window = MainWindow()
    window.app_state.open_new_case(tmp_path, "Smoke Test Case", "B. Hoff")
    window.show_disk_select()

    # Disk enumeration isn't available off Windows, so the screen should
    # have fallen back to the manual-entry form rather than crashing.
    assert not window.disk_select_screen.select_btn.isEnabled()

    window.disk_select_screen.source_desc.setText("Test Drive, S/N 1234")
    window.disk_select_screen.connector.setText("USB 3.0")
    window.disk_select_screen._add_manual()

    assert window.stack.currentWidget() is window.confirm_screen
    evidence_id = window.confirm_screen.evidence_id
    assert evidence_id == "EV001"

    window.confirm_screen.name_field.setText("B. Hoff")
    window.confirm_screen.checkbox.setChecked(True)
    assert window.confirm_screen.confirm_btn.isEnabled()
    window.confirm_screen._confirm()

    assert window.stack.currentWidget() is window.imaging_screen
    case = window.app_state.require_case()
    item = case._find_evidence(evidence_id)
    assert item["write_block_confirmed_at"] is not None


def test_new_case_dialog_flow_declining_signing_stays_unsigned(qapp, tmp_path, monkeypatch):
    """Drives the actual button-and-dialogs path (_new_case), not just
    AppState directly, declining the signing prompt should behave
    exactly like the tool did before signing existed."""
    monkeypatch.setattr(no_case_screen, "CASES_DIR", tmp_path)
    monkeypatch.setattr(QInputDialog, "getText", staticmethod(
        lambda *a, **k: ("Unsigned Case", True) if "Case name" in a[2] else ("B. Hoff", True)
    ))
    monkeypatch.setattr(QMessageBox, "question", staticmethod(lambda *a, **k: QMessageBox.StandardButton.No))

    window = MainWindow()
    window.no_case_screen._new_case()

    assert window.stack.currentWidget() is window.dashboard
    case = window.app_state.require_case()
    assert case.data["investigator_public_key"] is None


def test_new_case_dialog_flow_generates_key_when_signing_accepted(qapp, tmp_path, monkeypatch):
    key_dir = tmp_path / "keys"
    monkeypatch.setattr(no_case_screen, "CASES_DIR", tmp_path / "cases")
    monkeypatch.setattr(QInputDialog, "getText", staticmethod(
        lambda *a, **k: ("Signed Case", True) if "Case name" in a[2] else ("B. Hoff", True)
    ))
    monkeypatch.setattr(QMessageBox, "question", staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes))
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))
    # Cancel "use an existing key" (empty path) so the flow falls through
    # to generating a new one.
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: ("", "")))
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", staticmethod(lambda *a, **k: str(key_dir)))

    window = MainWindow()
    window.no_case_screen._new_case()

    assert window.stack.currentWidget() is window.dashboard
    case = window.app_state.require_case()
    assert case.data["investigator_public_key"] is not None
    assert any(key_dir.glob("*.key.pem"))
    assert "Signed: yes" in window.dashboard.header.text()


def test_open_case_prompts_for_key_when_case_is_signed(qapp, tmp_path, monkeypatch):
    private_path, _ = generate_investigator_key(tmp_path / "keys", "B. Hoff")
    case = Case.create_new(tmp_path / "cases", "Signed Case", "B. Hoff", private_key_path=private_path)
    case_dir = case.case_dir

    monkeypatch.setattr(QFileDialog, "getExistingDirectory", staticmethod(lambda *a, **k: str(case_dir)))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(private_path), "")))

    window = MainWindow()
    window.no_case_screen._open_case()

    assert window.stack.currentWidget() is window.dashboard
    reloaded = window.app_state.require_case()
    # Proves the key actually made it through: signing new entries only
    # works if AppState.open_existing_case got the private_key_path.
    reloaded.add_evidence("Seagate 1TB", "USB 3.0")
    assert "signature" in reloaded.data["audit_log"][-1]


def test_imaging_screen_format_combo_defaults_to_raw(qapp, tmp_path):
    window = MainWindow()
    window.app_state.open_new_case(tmp_path, "Smoke Test Case", "B. Hoff")

    assert window.imaging_screen.format_combo.count() == 2
    assert window.imaging_screen.format_combo.currentData() == "raw"
    writer = window.imaging_screen._make_writer(window.app_state.require_case())
    assert isinstance(writer, RawWriter)


def test_imaging_screen_e01_selection_returns_e01writer(qapp, tmp_path):
    window = MainWindow()
    case = window.app_state.open_new_case(tmp_path, "Smoke Test Case", "B. Hoff")
    ev = case.add_evidence("Seagate 1TB", "USB 3.0")
    window.show_imaging_screen(ev)

    window.imaging_screen.format_combo.setCurrentIndex(1)
    writer = window.imaging_screen._make_writer(case)

    assert isinstance(writer, E01Writer)
    assert writer.case_number == case.data["case_id"]
    assert writer.evidence_number == ev


def test_imaging_screen_e01_option_disabled_when_unavailable(qapp, tmp_path, monkeypatch):
    monkeypatch.setattr(E01Writer, "is_available", staticmethod(lambda: False))
    window = MainWindow()
    window.app_state.open_new_case(tmp_path, "Smoke Test Case", "B. Hoff")

    assert window.imaging_screen.format_combo.model().item(1).isEnabled() is False
