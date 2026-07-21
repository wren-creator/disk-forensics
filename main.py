"""Entry point. GUI isn't wired up yet (see gui/main_window.py), this
just proves the core case lifecycle runs end to end from the CLI.
"""
from pathlib import Path

from core.case import Case

CASES_DIR = Path(__file__).parent / "cases"


def main() -> None:
    case = Case.create_new(CASES_DIR, case_name="Example Case", investigator="B. Hoff")
    print(f"Opened {case.data['case_id']} at {case.case_dir}")


if __name__ == "__main__":
    main()
