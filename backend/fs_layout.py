"""Filesystem consistency verification and allocated-range scanners for exFAT, NTFS, and FAT32."""
import os
import struct
import subprocess
from pathlib import Path
from edp_format import classify_filesystem

WLOG_SENTINEL = (1 << 64) - 1
WLOG_OPEN = 0
WLOG_CLOSE = 1


def _block_dev(dev: str) -> str:
    return dev.replace("/dev/rdisk", "/dev/disk", 1) if dev.startswith("/dev/rdisk") else dev


def _raw_dev(dev: str) -> str:
    return dev.replace("/dev/disk", "/dev/rdisk", 1) if dev.startswith("/dev/disk") else dev


def _merge_ranges(ranges, size):
    merged = []
    for off, length in sorted(ranges):
        if length <= 0:
            continue
        if off < 0 or off % 512 != 0 or length % 512 != 0 or off + length > size:
            raise ValueError("文件系统保存范围越界或未对齐")
        if merged and off <= merged[-1][0] + merged[-1][1]:
            prev_off, prev_len = merged[-1]
            merged[-1] = (prev_off, max(prev_off + prev_len, off + length) - prev_off)
        else:
            merged.append((off, length))
    return merged


# -------------------- exFAT --------------------

def validate_exfat(device: str):
    res = subprocess.run(
        ["/sbin/fsck_exfat", "-n", _raw_dev(device)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if res.returncode != 0:
        detail = (res.stdout + "\n" + res.stderr).strip()[-1000:]
        raise ValueError(f"exFAT 文件系统校验未通过，未写入 U 盘：{detail}")


def scan_exfat(reader, size: int, original_boot: bytes):
    boot = reader(0, 512)
    if len(boot) != 512 or boot[3:11] != b"EXFAT   " or boot[108] != 9 or boot[110] != 1:
        raise ValueError("可写保存仅支持标准单 FAT、512 字节扇区 exFAT")
    if struct.unpack_from("<H", boot, 106)[0] & 3:
        raise ValueError("exFAT 卷尚未正常卸载关闭，请关闭占用文件后重试")
    if original_boot[64:106] != boot[64:106] or original_boot[108:112] != boot[108:112]:
        raise ValueError("exFAT 卷几何参数已变化，已停止保存")

    fat_off, fat_len, heap_off, cluster_count, root_cl = struct.unpack_from("<IIIII", boot, 80)
    cluster_size = 512 << boot[109]
    if not (
        24 <= fat_off
        and fat_off + fat_len <= heap_off
        and 2 <= root_cl <= cluster_count + 1
        and heap_off * 512 + cluster_count * cluster_size <= size
        and heap_off * 512 <= 512 * 1024 * 1024
    ):
        raise ValueError("exFAT 布局参数异常")

    prefix_len = heap_off * 512
    prefix = reader(0, prefix_len)
    if len(prefix) != prefix_len:
        raise ValueError("exFAT 元数据读取不完整")

    def chain(first):
        seen = set()
        cur = first
        while True:
            if cur in seen or not (2 <= cur < cluster_count + 2):
                raise ValueError("exFAT 簇链异常")
            seen.add(cur)
            yield cur
            off = fat_off * 512 + cur * 4
            if off + 4 > (fat_off + fat_len) * 512:
                raise ValueError("exFAT FAT 索引越界")
            cur = struct.unpack_from("<I", prefix, off)[0]
            if cur >= 0xFFFFFFF8:
                return

    def cl_off(c):
        return prefix_len + (c - 2) * cluster_size

    bmp_entry = None
    for c in chain(root_cl):
        data = reader(cl_off(c), cluster_size)
        for i in range(0, len(data), 32):
            if data[i] == 0:
                break
            if data[i] == 0x81 and (data[i + 1] & 1) == 0:
                bmp_entry = data[i : i + 32]
                break
        if bmp_entry is not None:
            break
    if bmp_entry is None:
        raise ValueError("未找到 exFAT 分配位图")

    bmp_first = struct.unpack_from("<I", bmp_entry, 20)[0]
    bmp_len = struct.unpack_from("<Q", bmp_entry, 24)[0]
    if bmp_len != (cluster_count + 7) // 8:
        raise ValueError("exFAT 分配位图长度异常")

    chunks = []
    rem = bmp_len
    for c in chain(bmp_first):
        take = min(rem, cluster_size)
        chunks.append(reader(cl_off(c), cluster_size)[:take])
        rem -= take
        if rem == 0:
            break
    if rem != 0:
        raise ValueError("exFAT 分配位图数据不完整")

    bitmap = b"".join(chunks)
    ranges = [(0, prefix_len)]
    run_start = None
    for i in range(cluster_count):
        alloc = (bitmap[i >> 3] >> (i & 7)) & 1
        if alloc and run_start is None:
            run_start = i
        if run_start is not None and (not alloc or i == cluster_count - 1):
            end = i if not alloc else i + 1
            ranges.append((prefix_len + run_start * cluster_size, (end - run_start) * cluster_size))
            run_start = None

    return _merge_ranges(ranges, size), prefix_len


# -------------------- NTFS --------------------

def parse_write_log(wlog_path: Path, size: int):
    """Parse an exact binary write-range log emitted by libntfs-3g unix_io.

    Returns merged 512-byte-aligned ranges if the log is complete and cleanly
    closed (all open handles balanced with close sentinels), or None if absent,
    incomplete, or invalid (signaling fallback to full scan or abort).
    """
    if not wlog_path or not wlog_path.exists() or wlog_path.is_symlink():
        return None
    try:
        data = wlog_path.read_bytes()
    except OSError:
        return None
    if not data or len(data) % 16 != 0:
        return None

    depth = 0
    pairs = 0
    ranges = [(0, 512)]
    for pos in range(0, len(data), 16):
        off, length = struct.unpack_from("<QQ", data, pos)
        if off == WLOG_SENTINEL:
            if length == WLOG_OPEN:
                depth += 1
                pairs += 1
            elif length == WLOG_CLOSE:
                if depth <= 0:
                    return None
                depth -= 1
            else:
                return None
        else:
            if depth <= 0 or length == 0 or off >= size:
                return None
            aligned_start = (off // 512) * 512
            aligned_end = min(size, ((off + length + 511) // 512) * 512)
            if aligned_end <= aligned_start:
                return None
            ranges.append((aligned_start, aligned_end - aligned_start))

    if depth != 0 or pairs == 0:
        return None
    return _merge_ranges(ranges, size)


def _run_ntfs_tool(ntfs_bin_dir: Path, name: str, *args, env=None) -> bytes:
    tool_path = ntfs_bin_dir / name
    if not tool_path.is_file():
        raise ValueError(f"缺少 NTFS 工具组件：{name}")
    cmd = [str(tool_path)] + [_block_dev(str(a)) if str(a).startswith("/dev/rdisk") else str(a) for a in args]
    res = subprocess.run(cmd, capture_output=True, timeout=300, env=env)
    if res.returncode != 0:
        detail = (res.stdout + res.stderr).decode(errors="replace").strip()
        if "Volume is scheduled for check" in detail or "dirty" in detail.lower():
            raise ValueError(
                "NTFS_DIRTY:该 U 盘的 NTFS 交换区带有“需要磁盘检查”标记（上次在 Windows 下可能未正常弹出）。"
                "可点击下方「检测并修复 NTFS」安全检测并清除标记，或先用「只读模式」打开拷贝重要文件。"
            )
        raise ValueError(f"NTFS 校验未通过（退出码 {res.returncode}）：{detail[-1000:]}")
    return res.stdout


def validate_ntfs(device: str, ntfs_bin_dir: Path):
    _run_ntfs_tool(ntfs_bin_dir, "ntfsresize", "--info", "--no-action", _block_dev(device))


def run_ntfsfix_repair(device: str, ntfs_bin_dir: Path, write_log: Path) -> str:
    """Run ntfsfix -d on a shadow block device while recording every written byte range."""
    tool_path = ntfs_bin_dir / "ntfsfix"
    if not tool_path.is_file():
        raise ValueError("缺少 NTFS 修复工具组件：ntfsfix")
    env = dict(os.environ)
    env["EDP_NTFS_WRITE_LOG"] = str(write_log)
    cmd = [str(tool_path), "-d", _block_dev(device)]
    res = subprocess.run(cmd, capture_output=True, timeout=300, env=env)
    detail = (res.stdout + res.stderr).decode(errors="replace").strip()
    if res.returncode != 0:
        raise ValueError(f"NTFS 预修复未能完成（未改写 U 盘，退出码 {res.returncode}）：{detail[-1000:]}")
    return detail


def scan_ntfs(reader, size: int, device: str, original_boot: bytes, ntfs_bin_dir: Path, write_log: Path = None):
    boot = reader(0, 512)
    if classify_filesystem(boot, size) != "NTFS" or classify_filesystem(original_boot, size) != "NTFS":
        raise ValueError("NTFS 引导区校验失败")
    if original_boot[11:84] != boot[11:84]:
        raise ValueError("NTFS 卷几何参数或卷标序列号已变化，已停止保存")

    validate_ntfs(device, ntfs_bin_dir)

    if write_log is not None:
        logged_ranges = parse_write_log(write_log, size)
        if logged_ranges is not None:
            return logged_ranges, 512

    bps = struct.unpack_from("<H", boot, 11)[0]
    cluster_size = bps * boot[13]
    total_sectors = struct.unpack_from("<Q", boot, 40)[0]
    cluster_count = (total_sectors * 512) // cluster_size

    bitmap = _run_ntfs_tool(ntfs_bin_dir, "ntfscat", "--inode", "6", _block_dev(device))
    min_bmp = (cluster_count + 7) // 8
    if len(bitmap) < min_bmp or len(bitmap) > min_bmp + cluster_size:
        raise ValueError("NTFS 分配位图长度异常")

    ranges = [(0, 512)]
    tail_off = cluster_count * cluster_size
    if tail_off < size:
        ranges.append((tail_off, size - tail_off))

    run_start = None
    for i in range(cluster_count):
        alloc = (bitmap[i >> 3] >> (i & 7)) & 1
        if alloc and run_start is None:
            run_start = i
        if run_start is not None and (not alloc or i == cluster_count - 1):
            end = i if not alloc else i + 1
            ranges.append((run_start * cluster_size, (end - run_start) * cluster_size))
            run_start = None

    return _merge_ranges(ranges, size), 512


# -------------------- FAT32 --------------------

def validate_fat32(device: str):
    res = subprocess.run(
        ["/sbin/fsck_msdos", "-n", _raw_dev(device)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if res.returncode != 0:
        detail = (res.stdout + "\n" + res.stderr).strip()[-1000:]
        raise ValueError(f"FAT32 文件系统校验未通过，未写入 U 盘：{detail}")


def scan_fat32(reader, size: int, original_boot: bytes):
    boot = reader(0, 512)
    if classify_filesystem(boot, size) != "FAT32":
        raise ValueError("FAT32 引导区校验失败")
    if original_boot[11:50] != boot[11:50]:
        raise ValueError("FAT32 卷几何参数已变化，已停止保存")

    bps = struct.unpack_from("<H", boot, 11)[0]
    spc = boot[13]
    reserved = struct.unpack_from("<H", boot, 14)[0]
    fats = boot[16]
    total_sec = struct.unpack_from("<I", boot, 32)[0]
    fat_sec = struct.unpack_from("<I", boot, 36)[0]
    cluster_size = bps * spc
    heap_sec = reserved + fats * fat_sec
    prefix_len = heap_sec * 512
    cluster_count = (total_sec - heap_sec) // spc

    fat_bytes = reader(reserved * 512, fat_sec * 512)
    if len(fat_bytes) != fat_sec * 512:
        raise ValueError("FAT32 表读取不完整")

    ranges = [(0, prefix_len)]
    run_start = None
    for i in range(cluster_count):
        entry = struct.unpack_from("<I", fat_bytes, (i + 2) * 4)[0] & 0x0FFFFFFF
        alloc = entry != 0
        if alloc and run_start is None:
            run_start = i
        if run_start is not None and (not alloc or i == cluster_count - 1):
            end = i if not alloc else i + 1
            ranges.append((prefix_len + run_start * cluster_size, (end - run_start) * cluster_size))
            run_start = None

    return _merge_ranges(ranges, size), prefix_len
