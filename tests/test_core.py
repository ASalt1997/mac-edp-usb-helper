"""Unit tests for native crypto, EDP 0x206 metadata decoding, and disk safety guards."""
import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from disk_safety import _is_safe_external_usb
from edp_format import (
    FACTORY_DEFAULT_DERIVED,
    classify_filesystem,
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


if __name__ == "__main__":
    unittest.main()
