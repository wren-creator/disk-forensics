# Disk-Forensics

A forensic disk-imaging desktop tool: select a device, confirm it's
read-only, image it, analyze it, restore what you need. Every step is
gated behind an open **case**, and every action gets written to an
append-only, hash-chained audit log, so the tool produces a defensible
chain of custody rather than just a recovery utility.

## Workflow

```
Launch → Open/New Case (forced first screen)
       → Case dashboard (evidence items, audit log, add evidence)
       → Add Evidence → Disk Select → Confirm Read-Only → Image → Analyze → Restore
       → (every step logs to the audit log automatically)
       → Close Case → seal + chain-of-custody report
```

Nothing runs, disk selection, imaging, analysis, restore, without a case
open first. The workflow order is enforced in `core/case.py` itself
(`WorkflowError` if you try to image before confirming read-only, etc.),
not just by disabling GUI buttons.

## Layout

```
gui/            PySide6 screens, wired to core/case.py, see gui/main_window.py
core/
  case.py       Case model: hash-chained audit log, gated methods, seal on close
  writers.py    Pluggable image writer: RawWriter (done), E01Writer (stub)
  imager.py     Streaming read + inline SHA-256 + bad-sector zero-fill
  disk_enum.py  Windows WMI disk listing (Windows-only, see below)
  analyzer.py   pytsk3 wrapper: walks live + deleted files, magic-byte typing
  report.py     Chain-of-custody HTML report generator
tests/          pytest, run with `pytest`
cases/          per-case output, gitignored, .gitkeep only
```

## Why Windows-native, not WSL

Imaging runs through `\\.\PhysicalDriveX` handles directly (needs admin
rights via pywin32), not through WSL + `usbipd-win` passthrough. WSL
passthrough only reaches USB devices, so internal drives and hardware
write-blockers are unreachable, and it adds a virtualization layer
between the physical device and the image that's a liability for
forensic admissibility. Shortest, most auditable path from device to
bytes wins.

## Chain-of-custody design notes

- **Audit log**: each entry's hash includes the previous entry's hash,
  so editing any past entry breaks the chain (`verify_audit_chain()`).
- **Seal**: on case close, the evidence/analysis/restored tree is hashed
  and written to a `.seal.sha256` file *outside* the case folder.
  `case.json` and `reports/` are excluded from that hash, both would
  make the hash self-referential otherwise (this was a real bug caught
  early, see tests/test_case.py).
- **Known limitation**: read-only confirmation currently reflects what
  Windows reports (`StorageDevicePolicies\WriteProtect`), not a hardware
  write-blocker. That's a software claim, not a guarantee, and the GUI
  should say so rather than imply otherwise.

## Roadmap

- [ ] **E01Writer** — real Expert Witness Format support (compression,
      embedded metadata/hash blocks).
      **Dependency decision (2026-07-21): `pyewf`, opt-in only, not the
      default.** Researched both candidates:
        - `pyewf` (libyal/libewf): LGPL-3.0-or-later, Windows wheels are
          published on PyPI (cp310–cp312, win32/amd64) so the build
          complexity originally worried about isn't the blocker it
          looked like. But libyal's own docs mark the Python bindings
          "experimental"/"work in progress," and the latest PyPI
          release is from May 2024, over two years stale.
        - `pyaff4` (AFF4, Google/Schatz Forensic): ruled out for now,
          write support is currently broken in the library per its own
          issue tracker, a hard blocker regardless of format merits.
          AFF4 is also less universally expected by courts/EnCase/FTK
          than E01. Worth revisiting if/when write support is fixed
          upstream.
      Given this is a chain-of-custody tool, don't trust an
      experimental/stale C-extension binding to write evidence images
      by default. Plan: implement `E01Writer` against a pinned exact
      `pyewf` wheel version (not floating latest), keep `RawWriter` as
      the default/blessed path, and require a round-trip integrity test
      (write known data → read back via pyewf → hash match) passing in
      CI before `E01Writer` is offered as anything but opt-in/experimental
      in the GUI.
- [ ] Sign audit log entries / the seal with an investigator key (or
      TPM/DPAPI-backed key), a hash chain alone stops silent
      single-entry edits but not a full rewrite-and-recompute by
      whoever has write access to `case.json`.
- [ ] Hardware write-blocker detection/support, not just the OS
      `WriteProtect` registry flag.
- [x] `analyzer.py`: real pytsk3 implementation, walk the image and
      classify recoverable files by magic bytes + deletion metadata.
      Tested against a hand-built FAT12 image (`tests/test_analyzer.py`)
      with a live file and a file deleted the way FAT actually does it
      (0xE5 marker, freed FAT chain, entry/data left in place), still
      needs a run against a real captured image, not just a synthetic
      one.
      **Known limitation:** `recoverability="high"` means TSK could
      satisfy a read of the declared size, not that every byte is
      verified original content. FAT's undelete path assumes contiguous
      cluster allocation, if a deleted entry's size field is stale, TSK
      silently zero-pads past the real data rather than erroring, no
      signal exists at this layer to catch that.
- [x] `restore_screen.py`: pull actual bytes back out via
      `analyzer.extract_file()`, not just log the intent to restore.
      Runs in a background thread like imaging/analysis, logs bytes
      recovered vs. expected on every attempt, including failed ones,
      to `case.record_restore()`, and never zero-fills a partial file
      (that would misrepresent recovered content).
- [ ] `disk_enum.py`: test against real WMI output on Windows (written
      against the API, not yet run on real hardware).
- [x] Wire `gui/` screens up to PySide6 for real (disk select, confirm,
      imaging progress, analysis table, restore). Smoke-tested
      (`tests/test_gui_smoke.py`), still needs a real device to
      exercise the imaging/analysis paths end to end.
- [ ] PDF export for the chain-of-custody report, HTML only for now.

## Running tests

```
pip install -r requirements.txt
pytest
```
