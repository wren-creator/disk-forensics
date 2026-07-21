"""Entry point. `python main.py` launches the GUI; `python main.py --cli`
runs the original CLI smoke check that proves the case lifecycle works
without a display.
"""
import sys
from pathlib import Path

CASES_DIR = Path(__file__).parent / "cases"


def run_cli() -> None:
    from core.case import Case

    case = Case.create_new(CASES_DIR, case_name="Example Case", investigator="B. Hoff")
    print(f"Opened {case.data['case_id']} at {case.case_dir}")


def run_gui() -> None:
    from PySide6.QtWidgets import QApplication

    from gui.main_window import MainWindow

    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    if "--cli" in sys.argv:
        run_cli()
    else:
        run_gui()
