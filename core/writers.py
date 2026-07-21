"""Pluggable image-writer interface.

Raw (.dd) is a flat stream with no internal metadata, no compression, and
no self-authentication. Real forensic workflows lean on E01 or AFF4 for
that reason. Writers are swappable so adding E01 later doesn't mean
rewriting the imaging loop, only adding a class here.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path


class BaseWriter(ABC):
    extension: str = ""

    @abstractmethod
    def open(self, dest_path: Path) -> None:
        ...

    @abstractmethod
    def write(self, data: bytes) -> None:
        ...

    @abstractmethod
    def close(self) -> None:
        ...

    def __enter__(self) -> "BaseWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class RawWriter(BaseWriter):
    """Flat dd-style stream. What imager.py uses today."""

    extension = ".dd"

    def __init__(self) -> None:
        self._fh = None

    def open(self, dest_path: Path) -> None:
        self._fh = open(dest_path, "wb")

    def write(self, data: bytes) -> None:
        self._fh.write(data)

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None


class E01Writer(BaseWriter):
    """Expert Witness Format writer.

    Not implemented yet, this is the roadmap slot. E01 buys compression
    plus embedded hash/metadata blocks that investigators and courts
    expect, but requires libewf (via the pyewf bindings) as a dependency,
    which needs evaluation before committing to it: build complexity on
    Windows, licensing, and whether pyewf's maintenance state is healthy
    enough to depend on.
    """

    extension = ".E01"

    def open(self, dest_path: Path) -> None:
        raise NotImplementedError(
            "E01Writer is a planned roadmap item, see README Roadmap. "
            "Needs a decision on the pyewf/libewf dependency before implementation."
        )

    def write(self, data: bytes) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError
