"""Ironclad disk safety guard: strictly restricts all access to external physical USB disks."""
import os
import plistlib
import subprocess

FORBIDDEN_DISKS = {"disk0", "disk1", "disk2", "disk3"}


def _diskutil_plist(*args):
    raw = subprocess.check_output(["/usr/sbin/diskutil", *args], timeout=15)
    return plistlib.loads(raw)


def _is_safe_external_usb(disk_id, info):
    if not disk_id or not disk_id.startswith("disk") or "s" in disk_id[4:]:
        return False
    if disk_id in FORBIDDEN_DISKS:
        return False
    if info.get("Internal", True) is not False:
        return False
    if info.get("WholeDisk", False) is not True:
        return False
    if info.get("VirtualOrPhysical") != "Physical":
        return False
    if info.get("OSInternalMedia", False) is True:
        return False
    if info.get("RemovableMediaOrExternalDevice", False) is not True:
        return False
    content = str(info.get("Content", ""))
    if "APFS" in content:
        return False
    protocol = str(info.get("BusProtocol", "")).upper()
    if protocol != "USB":
        return False
    if info.get("TotalSize", 0) < 1024 * 1024:
        return False
    return True


def list_external_usb_disks():
    """Return metadata for strictly verified external physical USB disks only."""
    listing = _diskutil_plist("list", "-plist", "external", "physical")
    results = []
    for disk_id in listing.get("WholeDisks", []):
        try:
            info = _diskutil_plist("info", "-plist", disk_id)
        except Exception:
            continue
        if not _is_safe_external_usb(disk_id, info):
            continue
        vol_names = []
        for entry in listing.get("AllDisksAndPartitions", []):
            if entry.get("DeviceIdentifier") == disk_id:
                for part in entry.get("Partitions", []):
                    name = part.get("VolumeName")
                    if name:
                        vol_names.append(name)
        total = int(info.get("TotalSize", 0))
        media = info.get("MediaName") or "USB 移动磁盘"
        display_name = " / ".join(vol_names) if vol_names else media
        size_gb = total / 1e9
        results.append({
            "disk": disk_id,
            "total": total,
            "media": media,
            "volumes": vol_names,
            "label": f"{display_name} · {size_gb:.1f} GB",
        })
    return results


def assert_safe_usb_target(disk_id, expected_total, expected_sector12):
    """Re-verify every hardware and EDP identity invariant before opening a disk for writing."""
    info = _diskutil_plist("info", "-plist", disk_id)
    if not _is_safe_external_usb(disk_id, info):
        raise RuntimeError(f"安全拦截：拒绝写入非外置 USB 设备（{disk_id}）")
    if int(info.get("TotalSize", 0)) != expected_total:
        raise RuntimeError("安全拦截：目标 U 盘容量与解锁记录不一致")
    fd = os.open("/dev/r" + disk_id, os.O_RDONLY)
    try:
        sec12 = os.pread(fd, 512, 12 * 512)
        if sec12 != expected_sector12:
            raise RuntimeError("安全拦截：目标 U 盘标识与解锁记录不一致")
    finally:
        os.close(fd)


def find_verified_usb_disk(expected_total, expected_sector12):
    """Find the exact currently attached external USB disk matching total size and sector 12."""
    for item in list_external_usb_disks():
        if item["total"] != expected_total:
            continue
        fd = None
        try:
            fd = os.open("/dev/r" + item["disk"], os.O_RDONLY)
            if os.pread(fd, 512, 12 * 512) == expected_sector12:
                return item["disk"]
        except OSError:
            continue
        finally:
            if fd is not None:
                os.close(fd)
    raise RuntimeError("未找到原 U 盘，请确认 U 盘保持连接后再保存。")
