"""Atomic encrypted before/after journaling and safe write-back to verified external USB disks."""
import fcntl
import hashlib
import json
import os
import plistlib
import struct
import subprocess
import time
from pathlib import Path

from disk_safety import assert_safe_usb_target, find_verified_usb_disk
from edp_format import decrypt_volume_data, encrypt_volume_data
from fs_layout import parse_write_log, scan_exfat, scan_fat32, scan_ntfs, validate_exfat, validate_fat32


def _journal_paths(journal_dir: Path, identity: str):
    journal_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    return journal_dir / f"{identity}.journal", journal_dir / f"{identity}.tx.json"


def _save_tx(path: Path, data: dict):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
    with tmp.open("rb") as f:
        os.fsync(f.fileno())
    os.replace(tmp, path)
    dfd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def _iter_journal(path: Path, expected: dict):
    with path.open("rb") as f:
        header = json.loads(f.readline().decode("utf-8"))
        for k in ("identity", "start", "size", "total", "reference"):
            if header.get(k) != expected[k]:
                raise ValueError("恢复记录与当前 U 盘不匹配")
        prev_end = -1
        while True:
            desc = f.read(12)
            if not desc:
                return
            if len(desc) != 12:
                raise ValueError("恢复记录结构不完整")
            off, length = struct.unpack("<QI", desc)
            if (
                off % 512 != 0
                or length % 512 != 0
                or not (0 < length <= 1048576)
                or off + length > header["size"]
                or off <= prev_end
            ):
                raise ValueError("恢复记录扇区范围异常")
            old_ct = f.read(length)
            new_ct = f.read(length)
            if len(old_ct) != length or len(new_ct) != length:
                raise ValueError("恢复记录数据不完整")
            prev_end = off + length - 1
            yield off, old_ct, new_ct


def _pwrite_all(fd: int, offset: int, data: bytes):
    pos = 0
    while pos < len(data):
        n = os.pwrite(fd, data[pos:], offset + pos)
        if n <= 0:
            raise OSError("U 盘写入不完整")
        pos += n


def _full_flush(fd: int):
    os.fsync(fd)
    try:
        fcntl.fcntl(fd, 51)  # Darwin F_FULLFSYNC
    except OSError:
        pass


def _restore_from_journal(fd: int, journal_path: Path, expected: dict):
    for off, old_ct, _ in _iter_journal(journal_path, expected):
        _pwrite_all(fd, expected["start"] + off, old_ct)
    _full_flush(fd)
    for off, old_ct, _ in _iter_journal(journal_path, expected):
        if os.pread(fd, len(old_ct), expected["start"] + off) != old_ct:
            raise OSError("中断恢复后的校验失败")


def _expected_meta(exchange) -> dict:
    return {
        "identity": exchange.meta["identity"],
        "start": exchange.start,
        "size": exchange.size,
        "total": exchange.total,
        "reference": hashlib.sha256(exchange.meta["reference"]).hexdigest(),
    }


def recover_if_needed(exchange, journal_dir: Path) -> bool:
    journal_path, tx_path = _journal_paths(journal_dir, exchange.meta["identity"])
    if not tx_path.exists():
        return False
    state = json.loads(tx_path.read_text(encoding="utf-8"))
    if state.get("phase") != "writing":
        return False
    expected = _expected_meta(exchange)
    if _sha256_file(journal_path) != state.get("sha256"):
        raise ValueError("检测到上次保存中断，但恢复记录校验失败，已拒绝写入以保护数据。")
    for _ in _iter_journal(journal_path, expected):
        pass
    disk_id = find_verified_usb_disk(exchange.total, exchange.meta["reference"])
    assert_safe_usb_target(disk_id, exchange.total, exchange.meta["reference"])
    subprocess.run(["/usr/sbin/diskutil", "unmountDisk", disk_id], check=True, capture_output=True, timeout=30)
    fd = os.open("/dev/r" + disk_id, os.O_RDWR)
    try:
        _restore_from_journal(fd, journal_path, expected)
    finally:
        os.close(fd)
    _save_tx(tx_path, dict(state, phase="restored"))
    return True


def _prepare_journal(tmp_path: Path, expected: dict, ranges, reader, orig_ct_reader, key: bytes, crypto_mode: str) -> int:
    changed_bytes = 0
    with open(tmp_path, "wb") as f:
        os.chmod(tmp_path, 0o600)
        f.write((json.dumps(expected, ensure_ascii=False) + "\n").encode("utf-8"))
        for base, length in ranges:
            for off in range(base, base + length, 1048576):
                chunk_len = min(1048576, base + length - off)
                new_plain = reader(off, chunk_len)
                old_ct = orig_ct_reader(off, chunk_len)
                if len(new_plain) != chunk_len or len(old_ct) != chunk_len:
                    raise OSError("校验差异时读取数据不完整")
                old_plain = decrypt_volume_data(old_ct, key, crypto_mode)
                run_start = None
                for pos in range(0, chunk_len, 512):
                    differs = old_plain[pos : pos + 512] != new_plain[pos : pos + 512]
                    if differs and run_start is None:
                        run_start = pos
                    if run_start is not None and (not differs or pos + 512 == chunk_len):
                        end = pos if not differs else pos + 512
                        f.write(struct.pack("<QI", off + run_start, end - run_start))
                        f.write(old_ct[run_start:end])
                        f.write(encrypt_volume_data(new_plain[run_start:end], key, crypto_mode))
                        changed_bytes += end - run_start
                        run_start = None
        f.flush()
        os.fsync(f.fileno())
    return changed_bytes


def _find_attached_image(url: str):
    info = plistlib.loads(subprocess.check_output(["/usr/bin/hdiutil", "info", "-plist"], timeout=15))
    for img in info.get("images", []):
        if img.get("image-path") == url:
            return img
    return None


def _wait_wlog_closed(wlog_path: Path, size: int, timeout: float = 5.0):
    if not wlog_path or not wlog_path.exists():
        return None
    deadline = time.monotonic() + timeout
    while True:
        parsed = parse_write_log(wlog_path, size)
        if parsed is not None:
            return parsed
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def commit_session(
    exchange,
    session: dict,
    shadow_path: Path,
    journal_dir: Path,
    ntfs_bin_dir: Path,
    eject_usb: bool = True,
    repair_only: bool = False,
    write_log_path: Path = None,
) -> dict:
    identity = exchange.meta["identity"]
    shadow = shadow_path.resolve()
    if shadow.is_symlink():
        raise ValueError("临时修改文件路径异常")
    if write_log_path is not None and write_log_path.is_symlink():
        raise ValueError("临时写入日志路径异常")

    image = _find_attached_image(session["url"])
    if image is None:
        raise ValueError("未找到已挂载的交换区虚拟磁盘，请先确认交换区处于打开状态。")
    if Path(image.get("shadow-path", "")).resolve() != shadow or not image.get("writeable"):
        raise ValueError("当前会话不是可写挂载状态，无法保存。")

    devices = [e["dev-entry"] for e in image.get("system-entities", []) if e.get("dev-entry")]
    if len(devices) != 1:
        raise ValueError("交换区虚拟设备信息异常")
    dev_entry = devices[0]

    # 1. Cleanly unmount filesystem mount point before scanning & diffing
    fs_type = session.get("filesystem", "exFAT")
    if repair_only:
        if fs_type != "NTFS":
            raise ValueError("仅支持对 NTFS 交换区执行标记修复。")
        if write_log_path is None or parse_write_log(write_log_path, exchange.size) is None:
            raise ValueError("NTFS 修复写入日志不完整，已中止写回以保护数据。")
        subprocess.run(["/usr/sbin/diskutil", "unmountDisk", dev_entry], capture_output=True, timeout=30)
    elif fs_type == "NTFS":
        ntfs_mount = Path(session.get("ntfs_mount", ""))
        expected_mount = Path("/Volumes") / f"安全交换区-{identity[:8]}"
        if ntfs_mount != expected_mount or ntfs_mount.is_symlink():
            raise ValueError("NTFS 挂载路径校验失败")
        if ntfs_mount.is_mount():
            r = subprocess.run(["/sbin/umount", str(ntfs_mount)], capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                r2 = subprocess.run(["/usr/sbin/diskutil", "unmount", str(ntfs_mount)], capture_output=True, text=True, timeout=60)
                if r2.returncode != 0:
                    raise RuntimeError("仍有程序正在占用交换区文件，请先关闭打开的文档后重试。")
            deadline = time.monotonic() + 10
            while ntfs_mount.is_mount() and time.monotonic() < deadline:
                time.sleep(0.2)
            if ntfs_mount.is_mount():
                raise RuntimeError("交换区卸载超时，请先关闭正在使用交换区文件的应用后重试。")
        if write_log_path is not None and write_log_path.exists():
            _wait_wlog_closed(write_log_path, exchange.size, timeout=5.0)
        subprocess.run(["/usr/sbin/diskutil", "unmountDisk", dev_entry], capture_output=True, timeout=30)
    else:
        r = subprocess.run(["/usr/sbin/diskutil", "unmount", dev_entry], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            # Check if already unmounted
            img_now = _find_attached_image(session["url"])
            still_mounted = any(e.get("mount-point") for e in (img_now or {}).get("system-entities", []))
            if still_mounted:
                raise RuntimeError("仍有程序正在占用交换区文件，请先关闭打开的文档后重试。")

    # 2. Validate filesystem integrity on the local shadow block device
    raw_dev = dev_entry.replace("/dev/disk", "/dev/rdisk", 1)
    orig_boot = decrypt_volume_data(exchange.raw_read(exchange.start, 512), exchange.key, exchange.crypto_mode)

    if fs_type == "exFAT":
        validate_exfat(raw_dev)
    elif fs_type == "FAT32":
        validate_fat32(raw_dev)
    elif fs_type == "NTFS":
        pass  # validated inside scan_ntfs
    else:
        raise ValueError(f"暂不支持写回该文件系统：{fs_type}")

    # 3. Scan live allocated areas (or verified NTFS write-log) and build encrypted before/after journal
    journal_path, tx_path = _journal_paths(journal_dir, identity)
    expected = _expected_meta(exchange)
    if tx_path.exists() and json.loads(tx_path.read_text(encoding="utf-8")).get("phase") == "writing":
        raise ValueError("存在尚未恢复的写入事务记录")

    src_fd = os.open(raw_dev, os.O_RDONLY)
    try:
        reader = lambda off, n: os.pread(src_fd, n, off)
        if fs_type == "NTFS":
            ranges, heap_offset = scan_ntfs(
                reader,
                exchange.size,
                dev_entry,
                orig_boot,
                ntfs_bin_dir,
                write_log=write_log_path,
            )
        elif fs_type == "exFAT":
            ranges, heap_offset = scan_exfat(reader, exchange.size, orig_boot)
        elif fs_type == "FAT32":
            ranges, heap_offset = scan_fat32(reader, exchange.size, orig_boot)
        else:
            raise ValueError(f"不支持的文件系统：{fs_type}")

        tmp_journal = journal_path.with_suffix(".prepare")
        if tmp_journal.exists():
            tmp_journal.unlink()
        changed_bytes = _prepare_journal(
            tmp_journal,
            expected,
            ranges,
            reader,
            lambda off, n: exchange.raw_read(exchange.start + off, n),
            exchange.key,
            exchange.crypto_mode,
        )
    finally:
        os.close(src_fd)

    disk_id = find_verified_usb_disk(exchange.total, exchange.meta["reference"])

    # 4. If changes exist, perform atomic two-phase verified write to the verified USB drive ONLY
    if changed_bytes > 0:
        os.replace(tmp_journal, journal_path)
        sha = _sha256_file(journal_path)
        _save_tx(tx_path, dict(expected, phase="prepared", sha256=sha, changed=changed_bytes))
        for _ in _iter_journal(journal_path, expected):
            pass

        # Re-verify hardware safety invariants right before O_RDWR
        assert_safe_usb_target(disk_id, exchange.total, exchange.meta["reference"])
        subprocess.run(["/usr/sbin/diskutil", "unmountDisk", disk_id], check=True, capture_output=True, timeout=30)

        target_fd = os.open("/dev/r" + disk_id, os.O_RDWR)
        try:
            if os.pread(target_fd, 512, 12 * 512) != exchange.meta["reference"]:
                raise RuntimeError("安全拦截：写入前检测到 U 盘标识异常")
            for off, old_ct, _ in _iter_journal(journal_path, expected):
                if os.pread(target_fd, len(old_ct), exchange.start + off) != old_ct:
                    raise RuntimeError("U 盘底层数据在保存前发生变化，已停止写入")

            _save_tx(tx_path, dict(expected, phase="writing", sha256=sha, changed=changed_bytes))
            try:
                # Stage 1: data clusters; Stage 2: filesystem metadata & boot sector
                for writing_data in (True, False):
                    for off, _, new_ct in _iter_journal(journal_path, expected):
                        if (off >= heap_offset) == writing_data:
                            _pwrite_all(target_fd, exchange.start + off, new_ct)
                    _full_flush(target_fd)

                # Read-back verification of every written sector
                for off, _, new_ct in _iter_journal(journal_path, expected):
                    if os.pread(target_fd, len(new_ct), exchange.start + off) != new_ct:
                        raise OSError("保存后回读校验失败，正在自动回滚")
            except BaseException:
                _restore_from_journal(target_fd, journal_path, expected)
                _save_tx(tx_path, dict(expected, phase="restored", sha256=sha, changed=changed_bytes))
                raise

            _save_tx(tx_path, dict(expected, phase="complete", sha256=sha, changed=changed_bytes))
        finally:
            os.close(target_fd)
    else:
        if tmp_journal.exists():
            tmp_journal.unlink()

    # 5. Clean up virtual disk, shadow file, write-log, mount dir, and optionally eject USB drive
    subprocess.run(["/usr/bin/hdiutil", "detach", dev_entry], capture_output=True, timeout=30)
    for p in (shadow, write_log_path):
        try:
            if p is not None and p.exists():
                p.unlink()
        except OSError:
            pass
    if fs_type == "NTFS" and not repair_only:
        ntfs_mount = Path(session.get("ntfs_mount", ""))
        if ntfs_mount.exists() and not ntfs_mount.is_mount():
            try:
                ntfs_mount.rmdir()
            except OSError:
                pass

    ejected = False
    if eject_usb:
        r = subprocess.run(["/usr/sbin/diskutil", "eject", disk_id], capture_output=True, timeout=30)
        ejected = r.returncode == 0
    else:
        subprocess.run(["/usr/sbin/diskutil", "mountDisk", disk_id], capture_output=True, timeout=15)

    return {"changed": changed_bytes, "disk": disk_id, "ejected": ejected}
