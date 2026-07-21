"""Walks a disk image with pytsk3 and produces a file listing for the
analysis screen. Stub: pytsk3 install is finicky enough (needs libtsk
built/linked) that it's worth wiring the GUI against this interface
first and filling in the real implementation as its own pass.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class RecoveredFile:
    name: str
    file_type: str          # magic-byte detected, not just extension
    size_bytes: int
    deleted_at: str | None
    recoverability: str     # "high" | "partial" | "overwritten"


def analyze_image(image_path: Path) -> list[RecoveredFile]:
    raise NotImplementedError(
        "analyzer.py is a stub, see README Roadmap. "
        "Will wrap pytsk3 to walk the filesystem in image_path and classify "
        "recoverable files by magic bytes + deletion metadata."
    )
