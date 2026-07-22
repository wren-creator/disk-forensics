"""E01Writer is backed by libewf's ewfacquirestream CLI tool via
subprocess, not the pyewf Python bindings: pyewf builds fine via plain
`pip install` on this Mac, but its write path came out compiled without
zlib support, a linkage issue in its own nested autotools build that
wasn't worth chasing further. ewfacquirestream is a properly-linked
binary from the same libyal/libewf project. Read-only pyewf works fine
here, so it's used below to verify the round trip.

These tests skip (not fail) when the tool or pyewf isn't available,
matching E01Writer's "opt-in, not default" status, see README Roadmap.
"""
from __future__ import annotations

import hashlib
import io

import pytest

from core.case import Case
from core.imager import image_device
from core.writers import E01Writer

pyewf = pytest.importorskip(
    "pyewf", reason="pyewf not installed, needed here to verify the round-trip read"
)

pytestmark = pytest.mark.skipif(
    not E01Writer.is_available(),
    reason="ewfacquirestream not on PATH, install libewf's CLI tools to exercise E01Writer",
)


def _sector_aligned_payload(repeat_unit: bytes, times: int) -> bytes:
    # ewfacquirestream is sector-oriented (default 512 bytes/sector) and
    # truncates a non-aligned trailing remainder, exactly correct for a
    # real disk imager, but it would make a non-aligned test payload look
    # like a hash mismatch bug that isn't actually there.
    payload = repeat_unit * times
    return payload[: len(payload) - (len(payload) % 512)]


def _read_back(e01_path) -> bytes:
    filenames = pyewf.glob(str(e01_path))
    handle = pyewf.handle()
    handle.open(filenames, mode="r")
    try:
        return handle.read(handle.get_media_size())
    finally:
        handle.close()


def test_e01writer_round_trip_matches_source_hash(tmp_path):
    payload = _sector_aligned_payload(b"forensic E01 round-trip test payload ", 2000)

    dest = tmp_path / "evidence.E01"
    writer = E01Writer(case_number="TESTCASE", evidence_number="EV001")
    writer.open(dest)
    writer.write(payload[:1000])
    writer.write(payload[1000:])
    writer.close()

    assert dest.exists()
    readback = _read_back(dest)
    assert hashlib.sha256(readback).hexdigest() == hashlib.sha256(payload).hexdigest()


def test_e01writer_raises_clear_error_when_binary_missing(tmp_path, monkeypatch):
    monkeypatch.setattr("core.writers.shutil.which", lambda name: None)
    writer = E01Writer()
    with pytest.raises(RuntimeError, match="ewfacquirestream"):
        writer.open(tmp_path / "evidence.E01")


def test_e01writer_works_as_drop_in_for_image_device(tmp_path):
    """The exact round-trip integrity test the roadmap called for: write
    known data through the real imaging pipeline, read it back via
    pyewf, hash match."""
    case = Case.create_new(tmp_path, "E01 Pipeline Test", "B. Hoff")
    ev = case.add_evidence("Test source", "USB 3.0")
    case.confirm_read_only(ev, "B. Hoff")

    payload = _sector_aligned_payload(b"disk-forensics E01 pipeline test ", 3000)
    source = io.BytesIO(payload)
    dest = case.case_dir / "evidence" / f"{ev}_drive.E01"

    writer = E01Writer(case_number=case.data["case_id"], evidence_number=ev)
    result = image_device(source, dest, writer, case, ev)

    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert dest.exists()

    readback = _read_back(dest)
    assert hashlib.sha256(readback).hexdigest() == result.sha256
