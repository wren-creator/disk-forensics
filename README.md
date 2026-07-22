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
  case.py       Case model: hash-chained + optionally signed audit log,
                gated methods, seal on close
  signing.py    Investigator-key signing (Ed25519), opt-in per case
  writers.py    Pluggable image writer: RawWriter (default), E01Writer
                (opt-in, needs ewfacquirestream on PATH)
  imager.py     Streaming read + inline SHA-256 + bad-sector zero-fill
  disk_enum.py  Windows WMI disk listing (Windows-only, see below)
  analyzer.py   pytsk3 wrapper: walks live + deleted files, magic-byte typing
  report.py     Chain-of-custody HTML report generator
tests/          pytest, run with `pytest`
cases/          per-case output, gitignored, .gitkeep only
keys/           investigator private keys, gitignored, .gitkeep only,
                same reasoning as cases/, never belongs in version control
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

- [x] **E01Writer** — real Expert Witness Format support (compression,
      embedded metadata/hash blocks). Implemented in `core/writers.py`.
      **Dependency decision revised (2026-07-22): `ewfacquirestream`
      subprocess, not `pyewf` in-process bindings.** The 2026-07-21 plan
      below called for `pyewf`. Attempting the implementation found a
      concrete blocker: `pyewf` (`libewf-python` on PyPI, version
      20240506) does build via plain `pip install` on macOS/arm64,
      contrary to what the original research assumed (it only found
      published Windows wheels), but the resulting build has write
      support disabled, a zlib linkage issue buried in its own nested
      autotools build. Root-causing that turned into a rabbit hole in a
      third-party library's build system, not this project, so instead
      `E01Writer` shells out to `ewfacquirestream`, the same
      libyal/libewf project's CLI tool, reads bytes from stdin and
      writes real E01 output, a properly-linked binary (`brew install
      libewf` on macOS; libewf also publishes Windows binaries via
      GitHub releases). pyewf's *read* path works fine on this Mac, so
      it's still used read-only to verify the round trip.
      **Round-trip integrity test passing:** `tests/test_writers.py`
      writes known data through `E01Writer`, including as a drop-in for
      the real `image_device()` pipeline, reads it back via pyewf, and
      checks the hash matches. Tests skip (not fail) when
      `ewfacquirestream` or `pyewf` isn't available, so the main suite
      doesn't require either to pass.
      **GUI wiring done (2026-07-22):** `imaging_screen.py` now has a
      format picker, Raw (.dd) selected by default, E01 available but
      labeled "experimental" and only enabled when
      `E01Writer.is_available()` finds `ewfacquirestream` on PATH.
      `RawWriter` stays the default/blessed path either way. Original
      2026-07-21 research on candidates (`pyewf` vs. `pyaff4`) kept
      below for context:
        - `pyewf` (libyal/libewf): LGPL-3.0-or-later. libyal's own docs
          mark the Python bindings "experimental"/"work in progress,"
          and the latest PyPI release is from May 2024, over two years
          stale, still true, and now confirmed to have a broken write
          path on at least one real platform.
        - `pyaff4` (AFF4, Google/Schatz Forensic): ruled out, write
          support is currently broken in the library per its own issue
          tracker, a hard blocker regardless of format merits. AFF4 is
          also less universally expected by courts/EnCase/FTK than E01.
          Worth revisiting if/when write support is fixed upstream.
- [x] Sign audit log entries / the seal with an investigator key.
      Implemented in `core/signing.py` (Ed25519 via `cryptography`) and
      wired into `core/case.py`: `Case.create_new(..., private_key_path=)`
      signs every audit entry and the seal, `verify_audit_chain()` and
      `verify_seal()` check signatures when a case has one.
      `tests/test_signing.py` demonstrates the actual gap this closes,
      not just that signing "works": the same rewrite-and-recompute
      attack (tamper an entry, walk forward fixing up every hash so the
      chain stays internally consistent) runs against both an unsigned
      case, where it succeeds silently, and a signed one, where it's
      caught, because the attacker doesn't have the private key needed
      to forge the entries' signatures.
      **Known limitation:** the private key is unencrypted PEM on disk
      wherever the caller points `key_dir`, not TPM/DPAPI-backed. That
      only matters if an attacker gets both `case.json` write access
      *and* a copy of the investigator's key file, still a real
      improvement over a hash chain alone, but not the full hardware-
      backed protection the original roadmap line named as an option.
      **GUI wiring done (2026-07-22):** `no_case_screen.py` offers
      signing when creating a new case, reuse an existing key (an
      investigator's key persists across cases) or generate a new one,
      shown once with a "back this up, it's not stored in the case
      folder" message. Opening an already-signed case prompts for the
      key too, skip it and the case still opens and verifies read-only
      (only the public key, embedded in `case.json`, is needed for
      that), it just can't accept new entries until reopened with the
      key. The dashboard header shows `Signed: yes/no`.
- [ ] Hardware write-blocker detection/support, not just the OS
      `WriteProtect` registry flag.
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

`tests/test_writers.py` (E01Writer) needs two things not in
`requirements.txt` since they're opt-in, not default: `ewfacquirestream`
on PATH (`brew install libewf` on macOS) and `pip install
libewf-python==20240506` (imports as `pyewf`, used read-only to verify
the round trip). Without them those tests skip, not fail.
