"""Walks a disk image with pytsk3 and produces a file listing for the
analysis screen: live files and files whose directory entry survives
deletion (the classic case a recovery tool exists for).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import pytsk3

# Read cap so a corrupted/bogus size field on a deleted entry can't force
# a multi-gigabyte read into memory just to sniff magic bytes.
MAX_READ_BYTES = 50 * 1024 * 1024

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x7fELF", "application/x-elf"),
    (b"MZ", "application/x-msdownload"),
]


@dataclass
class RecoveredFile:
    name: str
    file_type: str          # magic-byte detected, not just extension
    size_bytes: int
    deleted_at: str | None
    recoverability: str     # "high" | "partial" | "overwritten"


def classify_magic_bytes(header: bytes) -> str:
    for signature, file_type in MAGIC_SIGNATURES:
        if header.startswith(signature):
            return file_type
    if not header:
        return "empty"
    printable = sum(1 for b in header if 32 <= b < 127 or b in (9, 10, 13))
    if printable / len(header) > 0.9:
        return "text/plain"
    return "application/octet-stream"


def _read_content(f: "pytsk3.File", size: int) -> bytes | None:
    """Best-effort read of up to MAX_READ_BYTES. None means TSK couldn't
    pull the data back, most often because the clusters were reused by a
    later write."""
    if size == 0:
        return b""
    read_len = min(size, MAX_READ_BYTES)
    try:
        data = f.read_random(0, read_len)
    except OSError:
        return None
    if len(data) < read_len:
        return None
    return data


def _entry_to_recovered_file(f: "pytsk3.File", path: str) -> RecoveredFile | None:
    meta = f.info.meta
    name_info = f.info.name
    if meta is None or name_info is None:
        return None
    if meta.type != pytsk3.TSK_FS_META_TYPE_REG:
        return None

    is_deleted = not (name_info.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC)
    size = meta.size

    content = _read_content(f, size)
    file_type = classify_magic_bytes((content or b"")[:16])

    deleted_at = None
    if is_deleted:
        ts = meta.mtime or meta.crtime
        if ts:
            deleted_at = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

    if not is_deleted:
        recoverability = "high"
    elif size == 0:
        recoverability = "overwritten"
    elif content is None:
        recoverability = "overwritten"
    elif size > MAX_READ_BYTES:
        recoverability = "partial"
    else:
        recoverability = "high"

    return RecoveredFile(
        name=path,
        file_type=file_type,
        size_bytes=size,
        deleted_at=deleted_at,
        recoverability=recoverability,
    )


def _walk_dir(
    directory: "pytsk3.Directory",
    path: str,
    results: list[RecoveredFile],
    seen_inodes: set[int],
) -> None:
    for entry in directory:
        name_info = entry.info.name
        if name_info is None or name_info.name in (b".", b".."):
            continue

        meta = entry.info.meta
        if meta is None or meta.addr in seen_inodes:
            continue

        name = name_info.name.decode("utf-8", errors="replace")
        full_path = f"{path}/{name}" if path else name

        if meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
            seen_inodes.add(meta.addr)
            try:
                sub_dir = entry.as_directory()
            except OSError:
                continue
            _walk_dir(sub_dir, full_path, results, seen_inodes)
        elif meta.type == pytsk3.TSK_FS_META_TYPE_REG:
            recovered = _entry_to_recovered_file(entry, full_path)
            if recovered:
                results.append(recovered)


def analyze_image(image_path: Path) -> list[RecoveredFile]:
    """Walk every filesystem entry in image_path, live or deleted, and
    return a RecoveredFile per regular file found. Directory entries for
    deleted files that TSK can no longer resolve (overwritten inode,
    corrupted directory block) are invisible to this walk, same
    limitation any TSK-based tool has.
    """
    img = pytsk3.Img_Info(str(image_path))
    try:
        fs = pytsk3.FS_Info(img)
    except OSError as e:
        raise ValueError(f"No recognizable filesystem in {image_path}: {e}") from e

    root = fs.open_dir(path="/")
    results: list[RecoveredFile] = []
    _walk_dir(root, "", results, seen_inodes=set())
    return results
