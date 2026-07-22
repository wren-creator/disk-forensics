"""Shell window: holds the current Case in app state and refuses to show
any other screen until a case is open. Screens take the Case as a
dependency and write to it directly, none of them work standalone.
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QMainWindow, QStackedWidget

from core.case import Case
from gui.analysis_screen import AnalysisScreen
from gui.case_dashboard import CaseDashboard
from gui.confirm_screen import ConfirmScreen
from gui.disk_select_screen import DiskSelectScreen
from gui.imaging_screen import ImagingScreen
from gui.no_case_screen import NoCaseScreen
from gui.restore_screen import RestoreScreen


class AppState:
    def __init__(self) -> None:
        self.current_case: Case | None = None

    def require_case(self) -> Case:
        if self.current_case is None:
            raise RuntimeError("No case open, every screen requires an open Case")
        return self.current_case

    def open_new_case(self, base_dir: Path, case_name: str, investigator: str,
                       private_key_path: Path | None = None) -> Case:
        self.current_case = Case.create_new(base_dir, case_name, investigator,
                                             private_key_path=private_key_path)
        return self.current_case

    def open_existing_case(self, case_dir: Path, private_key_path: Path | None = None) -> Case:
        self.current_case = Case.load(case_dir, private_key_path=private_key_path)
        return self.current_case


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Disk-Forensics")
        self.resize(900, 600)

        self.app_state = AppState()

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)

        self.no_case_screen = NoCaseScreen(self)
        self.dashboard = CaseDashboard(self)
        self.disk_select_screen = DiskSelectScreen(self)
        self.confirm_screen = ConfirmScreen(self)
        self.imaging_screen = ImagingScreen(self)
        self.analysis_screen = AnalysisScreen(self)
        self.restore_screen = RestoreScreen(self)

        for screen in (
            self.no_case_screen, self.dashboard, self.disk_select_screen, self.confirm_screen,
            self.imaging_screen, self.analysis_screen, self.restore_screen,
        ):
            self.stack.addWidget(screen)

        self.show_no_case()

    def show_no_case(self) -> None:
        self.stack.setCurrentWidget(self.no_case_screen)

    def show_dashboard(self) -> None:
        self.dashboard.refresh()
        self.stack.setCurrentWidget(self.dashboard)

    def show_disk_select(self) -> None:
        self.disk_select_screen.refresh()
        self.stack.setCurrentWidget(self.disk_select_screen)

    def show_confirm_screen(self, evidence_id: str) -> None:
        self.confirm_screen.set_evidence(evidence_id)
        self.stack.setCurrentWidget(self.confirm_screen)

    def show_imaging_screen(self, evidence_id: str) -> None:
        self.imaging_screen.set_evidence(evidence_id)
        self.stack.setCurrentWidget(self.imaging_screen)

    def show_analysis_screen(self, evidence_id: str) -> None:
        self.analysis_screen.set_evidence(evidence_id)
        self.stack.setCurrentWidget(self.analysis_screen)

    def show_restore_screen(self, evidence_id: str, results) -> None:
        self.restore_screen.set_evidence(evidence_id, results)
        self.stack.setCurrentWidget(self.restore_screen)
