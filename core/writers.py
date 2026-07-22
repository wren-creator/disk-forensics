"""Pluggable image-writer interface.

Raw (.dd) is a flat stream with no internal metadata, no compression, and
no self-authentication. Real forensic workflows lean on E01 or AFF4 for
that reason. Writers are swappable so adding E01 later doesn't mean
rewriting the imaging loop, only adding a class here.
"""
from __future__ import annotations

import shutil
import subprocess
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
    """Expert Witness Format writer, backed by libewf's ewfacquirestream
    CLI tool via subprocess rather than the pyewf Python bindings.

    pyewf (libewf-python on PyPI) does build via plain `pip install` on
    macOS/arm64, contrary to what the original roadmap research assumed
    (it only found published Windows wheels), but the resulting build has
    write support disabled: a zlib linkage issue buried in its nested
    autotools build that wasn't worth chasing further, root-causing a
    third-party library's own build system is a rabbit hole, not part of
    this project. ewfacquirestream is the same libyal/libewf project, a
    properly-linked binary (Homebrew ships it; libewf also publishes
    Windows binaries via GitHub releases), and streaming bytes to its
    stdin fits BaseWriter's open/write/close shape directly.

    Requires ewfacquirestream on PATH. Opt-in, not the default,
    RawWriter stays the blessed path, see README Roadmap for the
    round-trip integrity test this needs before the GUI offers it as
    anything but experimental.
    """

    extension = ".E01"

    def __init__(self, case_number: str = "case", evidence_number: str = "evidence",
                 examiner_name: str = "", description: str = "") -> None:
        self.case_number = case_number
        self.evidence_number = evidence_number
        self.examiner_name = examiner_name
        self.description = description
        self._process: subprocess.Popen | None = None

    @staticmethod
    def is_available() -> bool:
        return shutil.which("ewfacquirestream") is not None

    def open(self, dest_path: Path) -> None:
        binary = shutil.which("ewfacquirestream")
        if binary is None:
            raise RuntimeError(
                "ewfacquirestream not found on PATH. E01Writer needs libewf's "
                "command line tools installed (`brew install libewf` on macOS; "
                "libewf also publishes Windows binaries via GitHub releases)."
            )

        dest_path.parent.mkdir(parents=True, exist_ok=True)
        # ewfacquirestream appends its own extension (.E01, .E02, ...) to
        # the target it's given, so hand it dest_path minus whatever
        # suffix the caller already put on it.
        target = str(dest_path.with_suffix(""))

        command = [
            binary, "-q", "-t", target,
            "-C", self.case_number, "-E", self.evidence_number,
            "-d", "sha256",
        ]
        if self.examiner_name:
            command += ["-e", self.examiner_name]
        if self.description:
            command += ["-D", self.description]

        self._process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def write(self, data: bytes) -> None:
        self._process.stdin.write(data)

    def close(self) -> None:
        if self._process is None:
            return
        process, self._process = self._process, None
        process.stdin.close()
        returncode = process.wait()
        if returncode != 0:
            stderr = process.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"ewfacquirestream failed (exit {returncode}): {stderr}")
