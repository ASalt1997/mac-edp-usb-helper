"""Unit tests for native crypto, EDP 0x206 metadata decoding, and disk safety guards."""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from disk_safety import _is_safe_external_usb
from fs_layout import (
    WLOG_CLOSE,
    WLOG_OPEN,
    WLOG_SENTINEL,
    parse_write_log,
    run_ntfsfix_repair,
    validate_ntfs,
)
from edp_format import (
    FACTORY_DEFAULT_DERIVED,
    aes128_decrypt,
    aes128_encrypt,
    classify_filesystem,
    detect_exchange_layout,
    edp_crc32,
    has_edp_legacy_signature,
    parse_metadata,
    sm4_decrypt,
    sm4_encrypt,
    verify_and_unwrap_key,
)


class TestEdpUsbCore(unittest.TestCase):
    def test_sm4_standard_vector_and_roundtrip(self):
        key = bytes.fromhex("0123456789abcdeffedcba9876543210")
        pt = bytes.fromhex("0123456789abcdeffedcba9876543210")
        ct = sm4_encrypt(pt, key)
        self.assertEqual(ct.hex(), "681edf34d206965e86b3e94f536e4246")
        self.assertEqual(sm4_decrypt(ct, key), pt)

        big = bytes(i & 0xFF for i in range(4096))
        self.assertEqual(sm4_decrypt(sm4_encrypt(big, key), key), big)

    def test_disk_safety_blocks_internal_and_virtual_disks(self):
        good = {
            "Internal": False,
            "WholeDisk": True,
            "VirtualOrPhysical": "Physical",
            "OSInternalMedia": False,
            "RemovableMediaOrExternalDevice": True,
            "Content": "FDisk_partition_scheme",
            "BusProtocol": "USB",
            "TotalSize": 128_000_000_000,
        }
        self.assertTrue(_is_safe_external_usb("disk4", good))
        self.assertFalse(_is_safe_external_usb("disk0", good))
        self.assertFalse(_is_safe_external_usb("disk3", good))
        self.assertFalse(_is_safe_external_usb("disk4s1", good))
        self.assertFalse(_is_safe_external_usb("disk5", dict(good, Internal=True)))
        self.assertFalse(_is_safe_external_usb("disk5", dict(good, VirtualOrPhysical="Virtual")))
        self.assertFalse(_is_safe_external_usb("disk5", dict(good, Content="Apple_APFS")))
        self.assertFalse(_is_safe_external_usb("disk5", dict(good, BusProtocol="Apple Fabric")))

    def test_filesystem_classification(self):
        # Synthetic exFAT boot sector
        exfat = bytearray(512)
        exfat[3:11] = b"EXFAT   "
        exfat[108] = 9
        struct.pack_into("<Q", exfat, 72, 100_000)
        exfat[510:512] = b"\x55\xaa"
        self.assertEqual(classify_filesystem(bytes(exfat), 100_000 * 512), "exFAT")

        # Synthetic NTFS boot sector
        ntfs = bytearray(512)
        ntfs[3:11] = b"NTFS    "
        struct.pack_into("<H", ntfs, 11, 512)
        ntfs[13] = 8
        struct.pack_into("<Q", ntfs, 40, 200_000)
        struct.pack_into("<QQ", ntfs, 48, 4, 100)
        ntfs[510:512] = b"\x55\xaa"
        self.assertEqual(classify_filesystem(bytes(ntfs), 200_000 * 512 + 4096), "NTFS")

    def test_default_password_unwrap(self):
        data_key = b"0123456789abcdef"
        wrapping = hashlib.md5(FACTORY_DEFAULT_DERIVED).digest()
        enc_key = sm4_encrypt(data_key, wrapping)
        rec = bytearray(96)
        rec[0:4] = b"EDPF"
        struct.pack_into("<I", rec, 12, 2)
        struct.pack_into("<QQQ", rec, 24, 1024, 512, 64 * 1024 * 1024)
        struct.pack_into("<I", rec, 48, edp_crc32(b"0000aaaa"))
        struct.pack_into("<I", rec, 52, edp_crc32(data_key))
        rec[56:72] = enc_key
        rec[88] = 2
        meta = {"record": bytes(rec), "version": 0x206}
        self.assertEqual(verify_and_unwrap_key(meta, "0000aaaa"), data_key)
        with self.assertRaises(ValueError):
            verify_and_unwrap_key(meta, "wrongpass")

    def test_legacy_signature(self):
        head = bytearray(13 * 512)
        folded = 0x1234
        plain = b"EDPF" + b"\x00" * 508
        words = struct.unpack("<256H", plain)
        enc = []
        k = folded
        for i, w in enumerate(words):
            enc.append(w ^ k)
            k = (k + 255 - i) & 0xFFFF
        head[7 * 512 : 8 * 512] = struct.pack("<256H", *enc)
        self.assertTrue(has_edp_legacy_signature(bytes(head)))

    def test_aes128_fips197_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = aes128_encrypt(pt, key)
        self.assertEqual(ct.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes128_decrypt(ct, key), pt)

    def test_detect_exchange_layout_modes_and_mbr(self):
        key = b"0123456789abcdef"
        rec = bytes(96)
        # 1. Plaintext NTFS volume
        ntfs = bytearray(512)
        ntfs[3:11] = b"NTFS    "
        struct.pack_into("<H", ntfs, 11, 512)
        ntfs[13] = 8
        struct.pack_into("<Q", ntfs, 40, 200_000)
        struct.pack_into("<QQ", ntfs, 48, 4, 100)
        ntfs[510:512] = b"\x55\xaa"
        base = 8192
        size = 200_000 * 512 + 4096
        img_plain = {base: bytes(ntfs), base + 512: bytes(512)}
        res = detect_exchange_layout(lambda o, n: img_plain.get(o, bytes(n)), base, size, key, rec)
        self.assertEqual(res["mode"], "plain")
        self.assertEqual(res["filesystem"], "NTFS")
        self.assertFalse(res["partitioned"])

        # 2. SM4-encrypted inner MBR pointing to exFAT at LBA 2048
        mbr = bytearray(512)
        mbr[446 + 4] = 0x07
        struct.pack_into("<II", mbr, 446 + 8, 2048, 100_000)
        mbr[510:512] = b"\x55\xaa"
        exfat = bytearray(512)
        exfat[3:11] = b"EXFAT   "
        exfat[108] = 9
        struct.pack_into("<Q", exfat, 72, 100_000)
        exfat[510:512] = b"\x55\xaa"
        img_mbr = {
            base: sm4_encrypt(bytes(mbr), key),
            base + 512: sm4_encrypt(bytes(512), key),
            base + 2048 * 512: sm4_encrypt(bytes(exfat), key),
        }
        res_mbr = detect_exchange_layout(lambda o, n: img_mbr.get(o, bytes(n)), base, 200_000 * 512, key, rec)
        self.assertEqual(res_mbr["mode"], "sm4_ecb")
        self.assertEqual(res_mbr["filesystem"], "exFAT")
        self.assertTrue(res_mbr["partitioned"])
        self.assertEqual(res_mbr["start"], base + 2048 * 512)

        # 3. AES-128-ECB raw exFAT
        img_aes = {base: aes128_encrypt(bytes(exfat), key), base + 512: bytes(512)}
        res_aes = detect_exchange_layout(lambda o, n: img_aes.get(o, bytes(n)), base, 200_000 * 512, key, rec)
        self.assertEqual(res_aes["mode"], "aes128_ecb")
        self.assertEqual(res_aes["filesystem"], "exFAT")

        # 4. Unknown format produces safe diagnostics
        res_unk = detect_exchange_layout(lambda o, n: bytes(n), base, 200_000 * 512, key, rec)
        self.assertEqual(res_unk["filesystem"], "unknown")
        self.assertTrue(res_unk["diagnostics"]["raw_zero"])

    def test_parse_write_log_validation(self):
        size = 1024 * 1024
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ok.wlog"
            recs = [
                (WLOG_SENTINEL, WLOG_OPEN),
                (1000, 100),      # aligns to [512, 1536)
                (1536, 512),      # adjacent -> merges with [512, 1536) and (0, 512) -> [0, 2048)
                (WLOG_SENTINEL, WLOG_CLOSE),
                (WLOG_SENTINEL, WLOG_OPEN),
                (65536, 4096),
                (WLOG_SENTINEL, WLOG_CLOSE),
            ]
            p.write_bytes(b"".join(struct.pack("<QQ", a, b) for a, b in recs))
            self.assertEqual(parse_write_log(p, size), [(0, 2048), (65536, 4096)])

            # Unclosed log must be rejected
            unclosed = Path(td) / "unclosed.wlog"
            unclosed.write_bytes(
                struct.pack("<QQ", WLOG_SENTINEL, WLOG_OPEN)
                + struct.pack("<QQ", 4096, 512)
            )
            self.assertIsNone(parse_write_log(unclosed, size))

            # Truncated log must be rejected
            trunc = Path(td) / "trunc.wlog"
            trunc.write_bytes(b"\x00" * 10)
            self.assertIsNone(parse_write_log(trunc, size))

            # Out-of-bounds offset must be rejected
            oob = Path(td) / "oob.wlog"
            oob.write_bytes(
                struct.pack("<QQ", WLOG_SENTINEL, WLOG_OPEN)
                + struct.pack("<QQ", size + 512, 512)
                + struct.pack("<QQ", WLOG_SENTINEL, WLOG_CLOSE)
            )
            self.assertIsNone(parse_write_log(oob, size))

            # Symlink must be rejected
            sym = Path(td) / "sym.wlog"
            os.symlink(p, sym)
            self.assertIsNone(parse_write_log(sym, size))

    def test_end_to_end_ntfs_dirty_repair_and_write_log_completeness(self):
        ntfsprogs = ROOT / "vendor" / "ntfs-3g_ntfsprogs-2022.10.3" / "ntfsprogs"
        mkntfs = ntfsprogs / "mkntfs"
        if not (mkntfs.is_file() and (ntfsprogs / "ntfsfix").is_file() and (ntfsprogs / "ntfsresize").is_file()):
            self.skipTest("vendor ntfsprogs not present")

        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "test.ntfs"
            reconstructed_img = Path(td) / "reconstructed.ntfs"
            wlog = Path(td) / "repair.wlog"

            # Create a 32 MiB real NTFS volume
            with img.open("wb") as f:
                f.truncate(32 * 1024 * 1024)
            subprocess.run(
                [str(mkntfs), "-F", "-f", "-s", "512", "-c", "4096", str(img)],
                check=True,
                capture_output=True,
            )

            # Mark it dirty (ntfsfix without -d sets VOLUME_IS_DIRTY)
            subprocess.run([str(ntfsprogs / "ntfsfix"), str(img)], check=True, capture_output=True)

            # validate_ntfs must reject with NTFS_DIRTY
            with self.assertRaises(ValueError) as ctx:
                validate_ntfs(str(img), ntfsprogs)
            self.assertTrue(str(ctx.exception).startswith("NTFS_DIRTY:"))

            before = img.read_bytes()

            # Repair with ntfsfix -d + write-log
            run_ntfsfix_repair(str(img), ntfsprogs, wlog)
            ranges = parse_write_log(wlog, len(before))
            self.assertIsNotNone(ranges)

            after = img.read_bytes()
            self.assertNotEqual(before, after)

            # Apply ONLY the logged ranges to `before` and verify 0 bytes missed!
            reconstructed = bytearray(before)
            for off, length in ranges:
                reconstructed[off : off + length] = after[off : off + length]
            self.assertEqual(bytes(reconstructed), after)

            # Reconstructed volume must pass full validate_ntfs cleanly
            reconstructed_img.write_bytes(bytes(reconstructed))
            validate_ntfs(str(reconstructed_img), ntfsprogs)


if __name__ == "__main__":
    unittest.main()
