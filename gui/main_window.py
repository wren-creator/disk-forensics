"""Shell window: holds the current Case in app state and refuses to show
any other screen until a case is open. Screens take the Case as a
dependency and write to it directly, none of them work standalone.

Stub. Wiring this up to actual PySide6 widgets is the next pass, this
just pins the shape so core/ has a caller to design against.
"""
from __future__ import annotations

from pathlib import Path

from core.case import Case


class AppState:
    def __init__(self) -> None:
        self.current_case: Case | None = None

    def require_case(self) -> Case:
        if self.current_case is None:
            raise RuntimeError("No case open, every screen requires an open Case")
        return self.current_case

    def open_new_case(self, base_dir: Path, case_name: str, investigator: str) -> Case:
        self.current_case = Case.create_new(base_dir, case_name, investigator)
        return self.current_case

    def open_existing_case(self, case_dir: Path) -> Case:
        self.current_case = Case.load(case_dir)
        return self.current_case


# Screens, in workflow order. Each is a TODO PySide6 QWidget:
#   disk_select_screen.py   -> list DiskInfo from core.disk_enum, pick one
#   confirm_screen.py       -> case.confirm_read_only()
#   imaging_screen.py       -> core.imager.image_device() in a QThread
#   analysis_screen.py      -> core.analyzer.analyze_image() into a QTableView
#   restore_screen.py       -> case.record_restore() per selected file
