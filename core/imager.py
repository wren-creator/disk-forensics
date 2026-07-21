r"""Streaming imager: reads a source device/file, writes it through a
BaseWriter, and computes SHA-256 inline (no second pass over the data).

Takes an already-open binary source rather than a path, so it works
against a plain file in tests and against a raw disk handle
(\\.\PhysicalDriveX via pywin32) in production without changing this
module.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable

from core.case import Case
from core.writers import BaseWriter

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB


@dataclass
class ImagingResult:
    image_path: Path
    sha256: str
    bytes_read: int
    bad_sectors: list[int] = field(default_factory=list)


def image_device(
    source: BinaryIO,
    dest_path: Path,
    writer: BaseWriter,
    case: Case,
    evidence_id: str,
    chunk_size: int = CHUNK_SIZE,
    progress_cb: Callable[[int], None] | None = None,
) -> ImagingResult:
    """Read `source` to EOF, writing through `writer`, hashing as it goes.

    On a read error the offset is logged as a bad sector, the block is
    zero-filled in the output so the image stays the same total size as
    the source (mirrors `dd conv=noerror,sync`), and reading continues
    from the next block rather than aborting the whole image.
    """
    case.record_imaging_start(evidence_id)

    hasher = hashlib.sha256()
    bytes_read = 0
    bad_sectors: list[int] = []

    writer.open(dest_path)
    try:
        while True:
            offset = bytes_read
            try:
                chunk = source.read(chunk_size)
            except OSError:
                bad_sectors.append(offset)
                chunk = b"\x00" * chunk_size

            if not chunk:
                break

            writer.write(chunk)
            hasher.update(chunk)
            bytes_read += len(chunk)
            if progress_cb:
                progress_cb(bytes_read)
    finally:
        writer.close()

    sha256 = hasher.hexdigest()
    case.record_imaging_complete(evidence_id, str(dest_path), sha256, bad_sectors=bad_sectors)

    return ImagingResult(image_path=dest_path, sha256=sha256, bytes_read=bytes_read, bad_sectors=bad_sectors)
