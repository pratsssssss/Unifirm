from __future__ import annotations

import stat
import struct
import sys
from pathlib import Path
import tempfile
import unittest
import zlib
import gzip
import lzma
from types import SimpleNamespace
from unittest.mock import patch

ARCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ARCH.parent.parent / "extraction"))   # extraction moved to extraction/extract.py

from extract import (CpioEntry, FirmwareError,
                     _cpio_parts, _decompress_uimage,
                     _extract_squashfs, _identify_extract, _parse_newc_at,
                     _trx_info, _uimage_info, _write_newc)


def newc_record(name: str, data: bytes, mode: int, inode: int, nlink: int = 1,
                magic: bytes = b"070701") -> bytes:
    raw_name = name.encode("utf-8") + b"\0"
    checksum = sum(data) & 0xffffffff if magic == b"070702" else 0
    fields = (inode, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(raw_name), checksum)
    record = bytearray(magic + b"".join(f"{value:08x}".encode("ascii") for value in fields))
    record.extend(raw_name)
    record.extend(b"\0" * ((-len(record)) % 4))
    record.extend(data)
    record.extend(b"\0" * ((-len(record)) % 4))
    return bytes(record)


def newc_archive() -> bytes:
    return b"".join((
        newc_record("bin", b"", stat.S_IFDIR | 0o755, 1),
        newc_record("bin/tool", b"\x7fELF-test", stat.S_IFREG | 0o755, 2),
        newc_record("etc", b"", stat.S_IFDIR | 0o755, 3),
        newc_record("etc/tool-link", b"../bin/tool\0", stat.S_IFLNK | 0o777, 4),
        newc_record("TRAILER!!!", b"", 0, 0),
    ))


def rootfs_archive() -> bytes:
    return b"".join((
        newc_record("bin", b"", stat.S_IFDIR | 0o755, 10),
        newc_record("bin/busybox", b"\x7fELF" + b"B" * 32, stat.S_IFREG | 0o755, 11),
        newc_record("etc", b"", stat.S_IFDIR | 0o755, 12),
        newc_record("TRAILER!!!", b"", 0, 0),
    ))


def uimage(payload: bytes, compression: int = 3, architecture: int = 5) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x27\x05\x19\x56"
    struct.pack_into(">I", header, 12, len(payload))
    struct.pack_into(">I", header, 24, zlib.crc32(payload) & 0xffffffff)
    header[29], header[31] = architecture, compression
    header[32:42] = b"test image"
    struct.pack_into(">I", header, 4, zlib.crc32(header) & 0xffffffff)
    return bytes(header) + payload


class FirmwareExtractionTests(unittest.TestCase):
    def test_newc_parser_and_extractor_preserve_modes_and_links(self) -> None:
        entries = _parse_newc_at(newc_archive(), 0)
        self.assertEqual([entry.name for entry in entries],
                         ["bin", "bin/tool", "etc", "etc/tool-link"])
        with tempfile.TemporaryDirectory() as temp:
            rootfs = Path(temp) / "rootfs"
            self.assertEqual(_write_newc(entries, rootfs), 4)
            target = rootfs / "bin/tool"
            self.assertEqual(target.read_bytes(), b"\x7fELF-test")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
            self.assertTrue((rootfs / "etc/tool-link").is_symlink())
            self.assertEqual((rootfs / "etc/tool-link").resolve(), target.resolve())

    def test_newc_parser_rejects_missing_trailer_and_unsafe_paths(self) -> None:
        with self.assertRaisesRegex(FirmwareError, "TRAILER"):
            _parse_newc_at(newc_archive()[:-112], 0)
        with self.assertRaisesRegex(FirmwareError, "absolute"):
            _cpio_parts("/etc/passwd")
        with self.assertRaisesRegex(FirmwareError, "unsafe"):
            _cpio_parts("../outside")

    def test_newc_crc_archive_checks_entry_checksum(self) -> None:
        archive = (newc_record("bin/busybox", b"\x7fELFdata", stat.S_IFREG | 0o755,
                               1, magic=b"070702") +
                   newc_record("TRAILER!!!", b"", 0, 0, magic=b"070702"))
        self.assertEqual(_parse_newc_at(archive, 0)[0].name, "bin/busybox")
        corrupted = bytearray(archive)
        corrupted[102:110] = b"00000000"
        with self.assertRaisesRegex(FirmwareError, "checksum mismatch"):
            _parse_newc_at(bytes(corrupted), 0)

    def test_newc_extractor_rejects_symlink_parent_escape(self) -> None:
        entries = [
            CpioEntry("outside", stat.S_IFLNK | 0o777, 1, 1, 0, 0, b"/tmp\0"),
            CpioEntry("outside/pwn", stat.S_IFREG | 0o600, 2, 1, 0, 0, b"bad"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            rootfs = Path(temp) / "rootfs"
            with self.assertRaisesRegex(FirmwareError, "escapes"):
                _write_newc(entries, rootfs)
            self.assertFalse(Path("/tmp/pwn").exists())

    def test_uimage_identification_checks_payload_crc_and_architecture(self) -> None:
        payload = b"firmware payload"
        parsed = _uimage_info(uimage(payload))
        self.assertEqual(parsed["architecture"], "mips")
        self.assertEqual(parsed["compression"], "lzma")
        self.assertTrue(parsed["header_crc_valid"])
        self.assertTrue(parsed["data_crc_valid"])
        self.assertEqual(parsed["payload"], payload)

    def test_uimage_decompression_accepts_arm_and_mips_and_rejects_other_cpus(self) -> None:
        payload = b"firmware payload"
        for architecture, expected in ((2, "arm"), (5, "mips")):
            parsed = _uimage_info(uimage(payload, compression=0, architecture=architecture))
            self.assertEqual(parsed["architecture"], expected)
            self.assertEqual(_decompress_uimage(parsed), payload)
        unsupported = _uimage_info(uimage(payload, compression=0, architecture=3))
        with self.assertRaisesRegex(FirmwareError, "supported CPUs are ARM and MIPS"):
            _decompress_uimage(unsupported)

    def test_arm_uimage_payload_is_decompressed_and_filesystem_extracted(self) -> None:
        kernel = lzma.compress(b"kernel bytes", format=lzma.FORMAT_ALONE)
        filesystem = rootfs_archive()
        trx = bytearray(28)
        trx[:4] = b"HDR0"
        struct.pack_into("<II", trx, 4, 28 + len(kernel) + len(filesystem), 0)
        struct.pack_into("<I", trx, 12, 1 << 16)
        struct.pack_into("<III", trx, 16, 28, 28 + len(kernel), 0)
        trx.extend(kernel + filesystem)
        struct.pack_into("<I", trx, 8, zlib.crc32(trx[12:]) ^ 0xffffffff)
        payload = bytes(trx)
        corrupted_trx = bytearray(payload)
        corrupted_trx[8] ^= 1
        with self.assertRaisesRegex(FirmwareError, "TRX image CRC mismatch"):
            _trx_info(bytes(corrupted_trx))
        firmware = uimage(payload, architecture=2)

        def extract(work: Path, name: str, image: bytes):
            image_path = work / name
            image_path.write_bytes(image)
            output = work / f"{name}.out"
            output.mkdir()
            with patch("extract._binwalk_scan", return_value={"available": False}), \
                    patch("extract._extract_squashfs", side_effect=FirmwareError("invalid superblock")):
                return _identify_extract(image_path, output)

        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            details, rootfs = extract(work, "valid-arm-trx.bin", firmware)
            self.assertEqual(details["uimage"]["architecture"], "arm")
            self.assertTrue(details["uimage"]["header_crc_valid"])
            self.assertTrue(details["uimage"]["data_crc_valid"])
            self.assertEqual(details["trx"]["kind"], "TRX")
            self.assertEqual(details["extraction"]["format"], "newc CPIO initramfs")
            self.assertEqual([layer["container"] for layer in details["container_layers"]],
                             ["uImage", "TRX", "filesystem"])
            self.assertTrue((rootfs / "bin/busybox").read_bytes().startswith(b"\x7fELF"))

            bad_header_crc = bytearray(firmware)
            bad_header_crc[8] ^= 1
            parsed_header = _uimage_info(bytes(bad_header_crc))
            self.assertFalse(parsed_header["header_crc_valid"])
            with self.assertRaisesRegex(FirmwareError, "uImage header CRC mismatch"):
                extract(work, "bad-header-crc.bin", bytes(bad_header_crc))

            bad_data_crc = bytearray(firmware)
            stored_data_crc = struct.unpack_from(">I", bad_data_crc, 24)[0]
            struct.pack_into(">I", bad_data_crc, 24, stored_data_crc ^ 1)
            corrected_header = bytearray(bad_data_crc[:64])
            corrected_header[4:8] = b"\0\0\0\0"
            struct.pack_into(">I", bad_data_crc, 4, zlib.crc32(corrected_header) & 0xffffffff)
            parsed_data = _uimage_info(bytes(bad_data_crc))
            self.assertTrue(parsed_data["header_crc_valid"])
            self.assertFalse(parsed_data["data_crc_valid"])
            self.assertIsNotNone(_trx_info(parsed_data["payload"]))
            with self.assertRaisesRegex(FirmwareError, "uImage payload CRC mismatch"):
                extract(work, "bad-data-crc.bin", bytes(bad_data_crc))

    def test_uimage_header_crc_mismatch_is_not_treated_as_a_valid_container(self) -> None:
        image = bytearray(uimage(b"firmware payload"))
        image[10] ^= 1
        parsed = _uimage_info(bytes(image))
        self.assertFalse(parsed["header_crc_valid"])

    def test_uimage_payload_precedes_incidental_raw_squashfs_magic(self) -> None:
        payload = lzma.compress(b"kernel bytes" + rootfs_archive(), format=lzma.FORMAT_ALONE)
        firmware = uimage(payload) + b"trailing data with an incidental hsqs marker"
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            image_path = work / "firmware.bin"
            image_path.write_bytes(firmware)
            output = work / "result"
            output.mkdir()
            with patch("extract._binwalk_scan", return_value={"available": False}), \
                    patch("extract._extract_squashfs", side_effect=FirmwareError("invalid superblock")):
                details, rootfs = _identify_extract(image_path, output)
            self.assertEqual(details["uimage"]["architecture"], "mips")
            self.assertTrue(details["uimage"]["header_crc_valid"])
            self.assertTrue(details["uimage"]["data_crc_valid"])
            self.assertEqual(details["extraction"]["format"], "newc CPIO initramfs")
            self.assertEqual(details["container_layers"][0]["container"], "uImage")
            self.assertTrue((rootfs / "bin/busybox").read_bytes().startswith(b"\x7fELF"))

    def test_nested_compression_chooses_valid_rootfs_after_unrelated_stream(self) -> None:
        payload = (b"kernel prefix" + gzip.compress(b"unrelated compressed text") +
                   b"kernel middle" + gzip.compress(rootfs_archive()))
        firmware = uimage(lzma.compress(payload, format=lzma.FORMAT_ALONE))
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            image_path = work / "firmware.bin"
            image_path.write_bytes(firmware)
            output = work / "result"
            output.mkdir()
            with patch("extract.shutil.which", return_value=None):
                details, rootfs = _identify_extract(image_path, output)
            self.assertEqual(details["extraction"]["format"], "newc CPIO initramfs")
            self.assertIn("gzip", str(details["container_layers"]))
            self.assertTrue((rootfs / "bin/busybox").is_file())

    def test_squashfs_extraction_still_validates_and_extracts_rootfs(self) -> None:
        def fake_unsquashfs(command: list[str], **_kwargs: object) -> SimpleNamespace:
            if "-s" in command:
                return SimpleNamespace(returncode=0, stdout="Squashfs valid superblock")
            destination = Path(command[command.index("-d") + 1])
            marker = destination / "bin/busybox"
            marker.parent.mkdir(parents=True)
            marker.write_bytes(b"\x7fELF" + b"S" * 32)
            return SimpleNamespace(returncode=0, stdout="created filesystem")

        with tempfile.TemporaryDirectory() as temp:
            extraction = Path(temp)
            rootfs = extraction / "rootfs"
            with patch("extract.shutil.which", return_value="/fake/unsquashfs"), \
                    patch("extract.subprocess.run", side_effect=fake_unsquashfs):
                result = _extract_squashfs(b"prefix hsqs superblock bytes", extraction, rootfs)
            self.assertEqual(result["format"], "SquashFS")
            self.assertTrue((rootfs / "bin/busybox").read_bytes().startswith(b"\x7fELF"))


if __name__ == "__main__":
    unittest.main()
