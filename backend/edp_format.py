"""Native EDP 0x206 / SM4 header parser, password verification, and filesystem classifier."""
import ctypes
import hashlib
import struct
import zlib
from pathlib import Path

LIB_PATH = Path(__file__).resolve().parent.parent / "native" / "libedpcrypto.dylib"
_LIB = ctypes.CDLL(str(LIB_PATH))

_LIB.edp_sm4_ecb.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
_LIB.edp_sm4_ecb.restype = None

_LIB.edp_aes128_ecb.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
_LIB.edp_aes128_ecb.restype = None

_LIB.edp_header_decrypt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_uint64,
]
_LIB.edp_header_decrypt.restype = None

_LIB.edp_find_master_key.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_void_p]
_LIB.edp_find_master_key.restype = ctypes.c_int

FACTORY_DEFAULT_RAW = b"0000aaaa"
FACTORY_DEFAULT_DERIVED = b"LtSWi[2f)j"


def edp_crc32(data: bytes) -> int:
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def sm4_decrypt(data: bytes, key: bytes) -> bytes:
    if len(data) % 16 != 0 or len(key) != 16:
        raise ValueError("SM4 解密数据长度异常")
    buf = ctypes.create_string_buffer(data, len(data))
    _LIB.edp_sm4_ecb(buf, len(data), key, 0)
    return buf.raw


def sm4_encrypt(data: bytes, key: bytes) -> bytes:
    if len(data) % 16 != 0 or len(key) != 16:
        raise ValueError("SM4 加密数据长度异常")
    buf = ctypes.create_string_buffer(data, len(data))
    _LIB.edp_sm4_ecb(buf, len(data), key, 1)
    return buf.raw


def aes128_decrypt(data: bytes, key: bytes) -> bytes:
    if len(data) % 16 != 0 or len(key) != 16:
        raise ValueError("AES 解密数据长度异常")
    buf = ctypes.create_string_buffer(data, len(data))
    _LIB.edp_aes128_ecb(buf, len(data), key, 0)
    return buf.raw


def aes128_encrypt(data: bytes, key: bytes) -> bytes:
    if len(data) % 16 != 0 or len(key) != 16:
        raise ValueError("AES 加密数据长度异常")
    buf = ctypes.create_string_buffer(data, len(data))
    _LIB.edp_aes128_ecb(buf, len(data), key, 1)
    return buf.raw


def decrypt_volume_data(data: bytes, key: bytes, mode: str) -> bytes:
    if mode == "sm4_ecb":
        return sm4_decrypt(data, key)
    if mode == "aes128_ecb":
        return aes128_decrypt(data, key)
    if mode == "plain":
        return data
    raise ValueError(f"不支持的解密模式：{mode}")


def encrypt_volume_data(data: bytes, key: bytes, mode: str) -> bytes:
    if mode == "sm4_ecb":
        return sm4_encrypt(data, key)
    if mode == "aes128_ecb":
        return aes128_encrypt(data, key)
    if mode == "plain":
        return data
    raise ValueError(f"不支持的加密模式：{mode}")


def parse_mbr_partitions(sector0: bytes, total_size: int):
    """Return list of (byte_offset, byte_size, part_type) if sector0 is a valid MBR."""
    if len(sector0) != 512 or sector0[510:512] != b"\x55\xaa":
        return []
    parts = []
    for i in range(4):
        ent = sector0[446 + i * 16 : 446 + (i + 1) * 16]
        boot_ind = ent[0]
        ptype = ent[4]
        lba_start, lba_count = struct.unpack_from("<II", ent, 8)
        if boot_ind not in (0x00, 0x80) or ptype == 0 or lba_start == 0 or lba_count == 0:
            continue
        off = lba_start * 512
        sz = lba_count * 512
        if off + sz <= total_size and sz >= 1024 * 1024:
            parts.append((off, sz, ptype))
    return parts


def parse_gpt_partitions(sec1: bytes, read_decrypted, total_size: int):
    """Return list of (byte_offset, byte_size) for non-empty GPT partitions."""
    if len(sec1) != 512 or sec1[0:8] != b"EFI PART":
        return []
    entries_lba = struct.unpack_from("<Q", sec1, 72)[0]
    num_entries, entry_size = struct.unpack_from("<II", sec1, 80)
    if entry_size < 128 or entry_size > 512 or num_entries == 0 or num_entries > 256:
        return []
    table_off = entries_lba * 512
    table_len = ((min(num_entries, 16) * entry_size + 511) // 512) * 512
    if table_off + table_len > total_size:
        return []
    table = read_decrypted(table_off, table_len)
    parts = []
    for i in range(min(num_entries, 16)):
        ent = table[i * entry_size : (i + 1) * entry_size]
        if not any(ent[0:16]):
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", ent, 32)
        if first_lba > 0 and last_lba >= first_lba:
            off = first_lba * 512
            sz = (last_lba - first_lba + 1) * 512
            if off + sz <= total_size and sz >= 1024 * 1024:
                parts.append((off, sz))
    return parts


def detect_exchange_layout(raw_reader, base_start: int, base_size: int, key: bytes, record: bytes):
    """Auto-detect cipher mode (sm4_ecb / plain / aes128_ecb), optional inner MBR/GPT offset, and filesystem."""
    raw0 = raw_reader(base_start, 512)
    raw1 = raw_reader(base_start + 512, 512) if base_size >= 1024 else b""

    for mode in ("sm4_ecb", "plain", "aes128_ecb"):
        b0 = decrypt_volume_data(raw0, key, mode)
        fs = classify_filesystem(b0, base_size)
        if fs != "unknown":
            return {"mode": mode, "filesystem": fs, "start": base_start, "size": base_size, "partitioned": False}

        # Check inner GPT at sector 1
        if len(raw1) == 512:
            b1 = decrypt_volume_data(raw1, key, mode)
            if b1[:8] == b"EFI PART":
                parts = parse_gpt_partitions(
                    b1,
                    lambda off, n, m=mode: decrypt_volume_data(raw_reader(base_start + off, n), key, m),
                    base_size,
                )
                for p_off, p_sz in parts:
                    pb = decrypt_volume_data(raw_reader(base_start + p_off, 512), key, mode)
                    pfs = classify_filesystem(pb, p_sz)
                    if pfs != "unknown":
                        return {
                            "mode": mode,
                            "filesystem": pfs,
                            "start": base_start + p_off,
                            "size": p_sz,
                            "partitioned": True,
                        }

        # Check inner MBR partition table at sector 0
        for p_off, p_sz, _ in parse_mbr_partitions(b0, base_size):
            pb = decrypt_volume_data(raw_reader(base_start + p_off, 512), key, mode)
            pfs = classify_filesystem(pb, p_sz)
            if pfs != "unknown":
                return {
                    "mode": mode,
                    "filesystem": pfs,
                    "start": base_start + p_off,
                    "size": p_sz,
                    "partitioned": True,
                }

    # Not matched: produce safe, zero-secret diagnostics so we can identify exotic formats accurately
    sm4_0 = sm4_decrypt(raw0, key)
    aes_0 = aes128_decrypt(raw0, key)
    sm4_1 = sm4_decrypt(raw1, key) if len(raw1) == 512 else b""
    sm4_12 = sm4_decrypt(raw_reader(base_start + 12 * 512, 512), key) if base_size >= 13 * 512 else b""

    def _safe_ascii(b: bytes) -> str:
        return "".join(chr(c) if 32 <= c < 127 else f"\\x{c:02x}" for c in b)

    diag = {
        "raw_zero": not any(raw0),
        "raw_55aa": raw0[510:512] == b"\x55\xaa",
        "raw_oem": _safe_ascii(raw0[3:11]),
        "raw_mbr": [raw0[446 + i * 16 + 4] for i in range(4)],
        "sm4_zero": not any(sm4_0),
        "sm4_55aa": sm4_0[510:512] == b"\x55\xaa",
        "sm4_oem": _safe_ascii(sm4_0[3:11]),
        "sm4_mbr": [sm4_0[446 + i * 16 + 4] for i in range(4)],
        "sm4_sec1": _safe_ascii(sm4_1[:8]),
        "sm4_sec12": _safe_ascii(sm4_12[3:11]),
        "aes_55aa": aes_0[510:512] == b"\x55\xaa",
        "aes_oem": _safe_ascii(aes_0[3:11]),
        "rec_hdr": record[4:24].hex(),
        "rec_tail": record[72:96].hex(),
    }
    return {"mode": None, "filesystem": "unknown", "diagnostics": diag}


def has_edp_legacy_signature(head: bytes) -> bool:
    if len(head) < 13 * 512:
        return False
    w0, w1 = struct.unpack_from("<HH", head, 7 * 512)
    k = w0 ^ 0x4445  # 'ED'
    return (w1 ^ ((k + 255) & 0xFFFF)) == 0x4650  # 'PF'


def parse_metadata(head: bytes) -> dict:
    if len(head) < 13 * 512:
        raise ValueError("安全 U 盘头部数据不完整")

    legacy = head[7 * 512 : 8 * 512]
    folded = struct.unpack_from("<H", legacy, 0)[0] ^ 0x4445
    words = struct.unpack("<256H", legacy)
    decoded_words = []
    k = folded
    for i, w in enumerate(words):
        decoded_words.append(w ^ k)
        k = (k + 255 - i) & 0xFFFF
    plain_legacy = struct.pack("<256H", *decoded_words)
    if plain_legacy[:4] != b"EDPF":
        raise ValueError("未检测到北信源 EDP 安全盘标识")

    sector12 = head[12 * 512 : 13 * 512]
    mk_buf = ctypes.create_string_buffer(4)
    if not _LIB.edp_find_master_key(sector12[:16], ctypes.c_uint16(folded), mk_buf):
        raise ValueError("未匹配到兼容的 EDP 主密钥格式")

    mk = mk_buf.raw
    decoded_buf = ctypes.create_string_buffer(512)
    _LIB.edp_header_decrypt(sector12, decoded_buf, 512, mk, ctypes.c_uint64(0))
    decoded = decoded_buf.raw

    version = struct.unpack_from("<H", decoded, 288)[0] ^ 0x88
    if decoded[:4] != b"EDPF":
        raise ValueError("EDP 分区表头校验失败")
    if version != 0x206:
        raise ValueError(f"暂不支持的 EDP 版本：0x{version:x}（当前支持 0x206）")

    records = [decoded[i : i + 96] for i in (0, 96, 192)]
    exchange_records = [
        r for r in records if r[:4] == b"EDPF" and struct.unpack_from("<I", r, 12)[0] == 2
    ]
    if len(exchange_records) != 1:
        raise ValueError(f"未找到唯一的交换区记录（找到 {len(exchange_records)} 个）")

    record = exchange_records[0]
    cipher_id = record[88]
    if cipher_id != 2:
        raise ValueError(f"暂不支持的交换区加密算法编号：{cipher_id}（当前支持 SM4=2）")

    start_lba, block_size, byte_size = struct.unpack_from("<QQQ", record, 24)
    start_offset = start_lba * block_size

    return {
        "record": record,
        "reference": sector12,
        "identity": hashlib.sha256(head[6 * 512 : 13 * 512]).hexdigest(),
        "version": version,
        "cipher_id": cipher_id,
        "start": start_offset,
        "block_size": block_size,
        "size": byte_size,
    }


def verify_and_unwrap_key(meta: dict, password: str) -> bytes:
    try:
        raw = password.encode("gbk")
    except UnicodeEncodeError:
        raise ValueError("密码包含安全 U 盘不支持的字符")

    record = meta["record"]
    expected_pw_crc = struct.unpack_from("<I", record, 48)[0]
    if not raw or edp_crc32(raw) != expected_pw_crc:
        raise ValueError("U 盘交换区密码不正确，请重新输入")

    if meta["version"] == 0x206 and raw == FACTORY_DEFAULT_RAW:
        raw = FACTORY_DEFAULT_DERIVED

    wrapping_key = hashlib.md5(raw).digest()
    data_key = sm4_decrypt(record[56:72], wrapping_key)
    expected_key_crc = struct.unpack_from("<I", record, 52)[0]
    if edp_crc32(data_key) != expected_key_crc:
        raise ValueError("交换区密钥校验失败")

    return data_key


def validate_bounds(meta: dict, total_size: int):
    block_size = meta["block_size"]
    start = meta["start"]
    size = meta["size"]
    if (
        block_size != 512
        or start < 8192
        or size < 1024 * 1024
        or start + size > total_size
        or size % 512 != 0
    ):
        raise ValueError("交换区偏移或容量信息异常，已停止读取")


def classify_filesystem(boot: bytes, size: int) -> str:
    if len(boot) != 512 or boot[510:512] != b"\x55\xaa":
        return "unknown"

    if boot[3:11] == b"EXFAT   ":
        bps_shift = boot[108]
        if bps_shift == 9:
            vol_len = struct.unpack_from("<Q", boot, 72)[0] * 512
            if 0 < vol_len <= size:
                return "exFAT"
        return "unknown"

    if boot[3:11] == b"NTFS    ":
        bps = struct.unpack_from("<H", boot, 11)[0]
        spc = boot[13]
        total_sectors = struct.unpack_from("<Q", boot, 40)[0]
        mft, mirror = struct.unpack_from("<QQ", boot, 48)
        if (
            bps == 512
            and spc > 0
            and (spc & (spc - 1)) == 0
            and spc <= 128
            and total_sectors > 0
            and total_sectors * bps <= size
            and 0 < mft < total_sectors // spc
            and 0 < mirror < total_sectors // spc
        ):
            return "NTFS"
        return "unknown"

    bps = struct.unpack_from("<H", boot, 11)[0]
    spc = boot[13]
    reserved = struct.unpack_from("<H", boot, 14)[0]
    fats = boot[16]
    root_entries = struct.unpack_from("<H", boot, 17)[0]
    total_sec = struct.unpack_from("<H", boot, 19)[0] or struct.unpack_from("<I", boot, 32)[0]
    fat16 = struct.unpack_from("<H", boot, 22)[0]
    fat_sec = fat16 or struct.unpack_from("<I", boot, 36)[0]
    if (
        bps != 512
        or spc == 0
        or (spc & (spc - 1)) != 0
        or spc > 128
        or reserved < 1
        or fats not in (1, 2)
        or fat_sec == 0
        or total_sec == 0
        or total_sec * bps > size
    ):
        return "unknown"

    data_sec = total_sec - reserved - fats * fat_sec - (root_entries * 32 + bps - 1) // bps
    clusters = data_sec // spc
    if data_sec <= 0 or clusters < 1:
        return "unknown"
    if clusters >= 65525 and root_entries == 0 and fat16 == 0 and boot[82:90] == b"FAT32   ":
        root_cl = struct.unpack_from("<I", boot, 44)[0]
        if 2 <= root_cl < clusters + 2 and (fat_sec * bps // 4) >= clusters + 2:
            return "FAT32"
    if 4085 <= clusters < 65525 and root_entries > 0 and fat16 > 0 and boot[54:62] == b"FAT16   ":
        if (fat_sec * bps // 2) >= clusters + 2:
            return "FAT16"
    return "unknown"
