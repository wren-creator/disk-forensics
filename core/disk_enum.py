r"""Physical disk enumeration for the disk-selection screen.

Windows-native via WMI (Win32_DiskDrive), not WSL + usbipd-win passthrough:
WSL only sees USB devices after explicit binding, can't reach internal
drives or hardware write-blockers at all, and adds a virtualization layer
between the physical device and the image that a defense attorney can
point at. Direct `\\.\PhysicalDriveX` handles are the shorter, more
auditable path.
"""
from __future__ import annotations

import platform
from dataclasses import dataclass


@dataclass
class DiskInfo:
    device_id: str          # e.g. \\.\PHYSICALDRIVE1
    model: str
    serial: str
    size_bytes: int
    media_type: str         # "External hard disk media", "Removable Media", etc.
    is_internal: bool
    write_protected: bool   # from StorageDevicePolicies\WriteProtect, not just "assumed"


def list_disks() -> list[DiskInfo]:
    if platform.system() != "Windows":
        raise NotImplementedError(
            "Disk enumeration is Windows-only (WMI Win32_DiskDrive). "
            "Running on a non-Windows host, so this is a stub."
        )

    import wmi  # type: ignore  # local import: only installable/available on Windows

    conn = wmi.WMI()
    disks = []
    for disk in conn.Win32_DiskDrive():
        is_internal = "external" not in (disk.MediaType or "").lower() and "removable" not in (disk.MediaType or "").lower()
        disks.append(DiskInfo(
            device_id=disk.DeviceID,
            model=disk.Model or "unknown",
            serial=(disk.SerialNumber or "").strip(),
            size_bytes=int(disk.Size or 0),
            media_type=disk.MediaType or "unknown",
            is_internal=is_internal,
            write_protected=_check_write_protect(),
        ))
    return disks


def _check_write_protect() -> bool:
    """Reads HKLM\\System\\CurrentControlSet\\Control\\StorageDevicePolicies\\WriteProtect.

    This is a machine-wide policy flag, not per-disk, so it confirms
    software-level write blocking was active system-wide at read time. It
    is not a substitute for a hardware write-blocker, and the GUI should
    say so rather than implying this check alone makes the acquisition
    court-defensible.
    """
    import winreg  # type: ignore

    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies",
        )
        value, _ = winreg.QueryValueEx(key, "WriteProtect")
        return bool(value)
    except FileNotFoundError:
        return False
