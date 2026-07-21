"""Builds a minimal FAT12 image by hand (classic 1.44MB floppy geometry,
one live file and one file whose directory entry survives deletion) so
analyzer.py can be exercised without needing a real disk or external
mkfs tools. Deletion is simulated the way FAT actually does it: the
first name byte is set to 0xE5 and the FAT chain is freed, but the
directory entry's size/start-cluster and the cluster's bytes on disk
are left untouched, exactly what makes the file recoverable.
"""
from __future__ import annotations

import struct
from pathlib import Path

import pytest
import pytsk3

from core.analyzer import RecoveredFile, analyze_image, classify_magic_bytes, extract_file

SECTOR = 512
RESERVED_SECTORS = 1
NUM_FATS = 2
SECTORS_PER_FAT = 9
ROOT_ENTRIES = 224
TOTAL_SECTORS = 2880
ROOT_DIR_SECTORS = (ROOT_ENTRIES * 32) // SECTOR
FAT_START = RESERVED_SECTORS
ROOT_DIR_START = FAT_START + NUM_FATS * SECTORS_PER_FAT
DATA_START = ROOT_DIR_START + ROOT_DIR_SECTORS

LIVE_CONTENT = b"\x89PNG\r\n\x1a\nlive file magic bytes padding..."
DELETED_CONTENT = b"this deleted text should still be readable off disk"


def _set_fat12_entry(fat: bytearray, cluster: int, value: int) -> None:
    offset = cluster + (cluster // 2)
    if cluster % 2 == 0:
        fat[offset] = value & 0xFF
        fat[offset + 1] = (fat[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)
    else:
        fat[offset] = (fat[offset] & 0x0F) | ((value & 0x0F) << 4)
        fat[offset + 1] = (value >> 4) & 0xFF


# FAT date/time packed fields: date = (year-1980)<<9 | month<<5 | day,
# time = hour<<11 | minute<<5 | (second//2). 2026-01-01 12:00:00.
_FAT_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1
_FAT_TIME = (12 << 11)


def _make_dir_entry(name83: bytes, cluster: int, size: int, deleted: bool = False) -> bytearray:
    entry = bytearray(32)
    entry[0:11] = name83
    if deleted:
        entry[0] = 0xE5
    entry[11] = 0x20  # archive attribute
    struct.pack_into("<H", entry, 14, _FAT_TIME)  # creation time
    struct.pack_into("<H", entry, 16, _FAT_DATE)  # creation date
    struct.pack_into("<H", entry, 18, _FAT_DATE)  # last access date
    struct.pack_into("<H", entry, 22, _FAT_TIME)  # write time
    struct.pack_into("<H", entry, 24, _FAT_DATE)  # write date
    struct.pack_into("<H", entry, 26, cluster)
    struct.pack_into("<I", entry, 28, size)
    return entry


def _build_fat12_image(path: Path) -> None:
    img = bytearray(TOTAL_SECTORS * SECTOR)

    boot = bytearray(SECTOR)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", boot, 11, SECTOR)
    boot[13] = 1  # sectors per cluster
    struct.pack_into("<H", boot, 14, RESERVED_SECTORS)
    boot[16] = NUM_FATS
    struct.pack_into("<H", boot, 17, ROOT_ENTRIES)
    struct.pack_into("<H", boot, 19, TOTAL_SECTORS)
    boot[21] = 0xF0  # media descriptor
    struct.pack_into("<H", boot, 22, SECTORS_PER_FAT)
    struct.pack_into("<H", boot, 24, 18)  # sectors per track
    struct.pack_into("<H", boot, 26, 2)   # heads
    boot[38] = 0x29
    struct.pack_into("<I", boot, 39, 0x12345678)
    boot[43:54] = b"TESTDISK   "
    boot[54:62] = b"FAT12   "
    boot[510:512] = b"\x55\xaa"
    img[0:SECTOR] = boot

    fat = bytearray(SECTORS_PER_FAT * SECTOR)
    fat[0] = 0xF0
    fat[1] = 0xFF
    fat[2] = 0xFF
    _set_fat12_entry(fat, 2, 0xFFF)  # live file: single cluster, EOF
    _set_fat12_entry(fat, 3, 0x000)  # deleted file: chain freed
    for i in range(NUM_FATS):
        start = (FAT_START + i * SECTORS_PER_FAT) * SECTOR
        img[start:start + len(fat)] = fat

    root = bytearray(ROOT_DIR_SECTORS * SECTOR)
    root[0:32] = _make_dir_entry(b"LIVE    TXT", 2, len(LIVE_CONTENT))
    root[32:64] = _make_dir_entry(b"DELETED TXT", 3, len(DELETED_CONTENT), deleted=True)
    img[ROOT_DIR_START * SECTOR:(ROOT_DIR_START + ROOT_DIR_SECTORS) * SECTOR] = root

    for cluster, content in ((2, LIVE_CONTENT), (3, DELETED_CONTENT)):
        sector = DATA_START + (cluster - 2)
        offset = sector * SECTOR
        img[offset:offset + len(content)] = content.ljust(SECTOR, b"\x00")[:SECTOR]

    path.write_bytes(img)


@pytest.fixture
def fat12_image(tmp_path) -> Path:
    image_path = tmp_path / "fat12_test.dd"
    _build_fat12_image(image_path)
    return image_path


def test_classify_magic_bytes_known_signatures():
    assert classify_magic_bytes(b"\x89PNG\r\n\x1a\nrest") == "image/png"
    assert classify_magic_bytes(b"%PDF-1.4 rest") == "application/pdf"
    assert classify_magic_bytes(b"PK\x03\x04rest") == "application/zip"


def test_classify_magic_bytes_falls_back_to_text_or_binary():
    assert classify_magic_bytes(b"plain readable text") == "text/plain"
    assert classify_magic_bytes(bytes(range(200, 220))) == "application/octet-stream"
    assert classify_magic_bytes(b"") == "empty"


def test_analyze_image_finds_live_and_deleted_files(fat12_image):
    results = analyze_image(fat12_image)
    by_name = {r.name: r for r in results}

    # TSK renders a deleted FAT entry's leading 0xE5 marker byte as "_",
    # the same convention tools like `fls` use, so "DELETED.TXT" (marker
    # byte set) surfaces as "_ELETED.TXT".
    assert set(by_name) == {"LIVE.TXT", "_ELETED.TXT"}

    live = by_name["LIVE.TXT"]
    assert live.recoverability == "high"
    assert live.deleted_at is None
    assert live.file_type == "image/png"
    assert live.size_bytes == len(LIVE_CONTENT)

    deleted = by_name["_ELETED.TXT"]
    assert deleted.recoverability == "high"
    assert deleted.deleted_at is not None
    assert deleted.file_type == "text/plain"
    assert deleted.size_bytes == len(DELETED_CONTENT)


def test_analyze_image_rejects_non_filesystem_image(tmp_path):
    junk_path = tmp_path / "junk.dd"
    junk_path.write_bytes(b"\x00" * 4096)

    with pytest.raises(ValueError):
        analyze_image(junk_path)


def test_extract_file_recovers_live_file_bytes(fat12_image, tmp_path):
    results = analyze_image(fat12_image)
    live = next(r for r in results if r.name == "LIVE.TXT")

    dest = tmp_path / "restored" / "LIVE.TXT"
    written = extract_file(fat12_image, live.inode, dest, live.size_bytes)

    assert written == len(LIVE_CONTENT)
    assert dest.read_bytes() == LIVE_CONTENT


def test_extract_file_recovers_deleted_file_bytes(fat12_image, tmp_path):
    results = analyze_image(fat12_image)
    deleted = next(r for r in results if r.name == "_ELETED.TXT")

    dest = tmp_path / "restored" / "recovered.txt"
    written = extract_file(fat12_image, deleted.inode, dest, deleted.size_bytes)

    assert written == len(DELETED_CONTENT)
    assert dest.read_bytes() == DELETED_CONTENT


def test_extract_file_returns_zero_and_removes_file_when_unrecoverable(fat12_image, tmp_path):
    # TSK's FAT undelete is best-effort contiguous-cluster recovery: a
    # deleted entry with a stale/oversized declared size doesn't error,
    # it silently zero-pads past the real data (verified empirically,
    # this is the reason recoverability="high" from analyze_image means
    # "TSK could satisfy the read," not "verified byte-for-byte
    # accurate"). To exercise extract_file's actual OSError path, target
    # $OrphanFiles instead: a real inode TSK synthesizes for every FAT
    # image with no readable data attribute at all.
    img = pytsk3.Img_Info(str(fat12_image))
    fs = pytsk3.FS_Info(img)
    root = fs.open_dir(path="/")
    orphan_inode = next(
        f.info.meta.addr for f in root
        if f.info.meta is not None and f.info.name.name == b"$OrphanFiles"
    )

    dest = tmp_path / "restored" / "recovered.txt"
    written = extract_file(fat12_image, orphan_inode, dest, expected_size=100)

    assert written == 0
    assert not dest.exists()
