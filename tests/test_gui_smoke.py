"""Headless smoke test: drives the actual widget tree (QT_QPA_PLATFORM=
offscreen, set in conftest.py) through open-case -> add evidence
manually -> confirm read-only -> land on imaging screen. Doesn't cover
real disk enumeration, imaging, or analysis, those need a real Windows
host / pytsk3 environment, this only proves the screens wire together
without crashing.
"""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from gui.main_window import MainWindow


def test_app_starts_on_no_case_screen(qapp, tmp_path, monkeypatch):
    import gui.no_case_screen as no_case_screen
    monkeypatch.setattr(no_case_screen, "CASES_DIR", tmp_path)

    window = MainWindow()
    assert window.stack.currentWidget() is window.no_case_screen


def test_new_case_reaches_dashboard(qapp, tmp_path, monkeypatch):
    import gui.no_case_screen as no_case_screen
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
