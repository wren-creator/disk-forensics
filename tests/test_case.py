import io
import json

import pytest

from core.case import Case, WorkflowError
from core.imager import image_device
from core.writers import RawWriter


def test_create_new_builds_folder_structure(tmp_path):
    case = Case.create_new(tmp_path, "Test Case", "B. Hoff")
    for sub in ("evidence", "analysis", "restored", "reports"):
        assert (case.case_dir / sub).is_dir()
    assert (case.case_dir / "case.json").is_file()


def test_gating_enforces_workflow_order(tmp_path):
    case = Case.create_new(tmp_path, "Test Case", "B. Hoff")
    ev = case.add_evidence("Seagate 1TB, S/N XXXX", "USB 3.0")

    with pytest.raises(WorkflowError):
        case.record_imaging_start(ev)

    case.confirm_read_only(ev, "B. Hoff")
    case.record_imaging_start(ev)

    with pytest.raises(WorkflowError):
        case.record_analysis(ev, file_count=10)


def test_audit_chain_detects_tampering(tmp_path):
    case = Case.create_new(tmp_path, "Test Case", "B. Hoff")
    case.add_evidence("Seagate 1TB", "USB 3.0")
    assert case.verify_audit_chain() is True

    manifest = case.case_dir / "case.json"
    data = json.loads(manifest.read_text())
    data["audit_log"][0]["detail"] = "tampered"
    manifest.write_text(json.dumps(data, indent=2))

    reloaded_data = json.loads(manifest.read_text())
    tampered_case = Case(case_dir=case.case_dir, data=reloaded_data)
    assert tampered_case.verify_audit_chain() is False


def test_seal_survives_reload_and_detects_evidence_tampering(tmp_path):
    case = Case.create_new(tmp_path, "Test Case", "B. Hoff")
    ev = case.add_evidence("Seagate 1TB", "USB 3.0")
    case.confirm_read_only(ev, "B. Hoff")

    source = io.BytesIO(b"fake disk bytes" * 1000)
    dest = case.case_dir / "evidence" / f"{ev}_drive.dd"
    image_device(source, dest, RawWriter(), case, ev)

    seal_dir = tmp_path / "seals"
    seal_path = case.close_case(seal_dir)
    assert case.verify_seal(seal_path) is True

    reloaded = Case.load(case.case_dir)
    assert reloaded.verify_seal(seal_path) is True

    dest.write_bytes(b"tampered evidence bytes")
    assert reloaded.verify_seal(seal_path) is False


def test_imager_zero_fills_on_read_error(tmp_path):
    case = Case.create_new(tmp_path, "Test Case", "B. Hoff")
    ev = case.add_evidence("Damaged drive", "USB 3.0")
    case.confirm_read_only(ev, "B. Hoff")

    class FlakySource:
        def __init__(self, chunks):
            self._chunks = list(chunks)

        def read(self, size):
            if not self._chunks:
                return b""
            chunk = self._chunks.pop(0)
            if chunk is None:
                raise OSError("simulated bad sector")
            return chunk

    source = FlakySource([b"good chunk one", None, b"good chunk two"])
    dest = case.case_dir / "evidence" / f"{ev}_drive.dd"
    result = image_device(source, dest, RawWriter(), case, ev, chunk_size=14)

    assert len(result.bad_sectors) == 1
    item = case._find_evidence(ev)
    assert len(item["bad_sectors"]) == 1
