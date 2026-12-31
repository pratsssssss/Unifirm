#!/usr/bin/env python3
"""Firmware container identification (no extraction, no CPU-architecture decision).

    formats.py <firmware.bin> [report.json]

Recognises the outer container of a firmware image: U-Boot legacy uImage (header + payload CRC), Broadcom TRX
(top level, or inside a uImage payload), newc CPIO archives, SquashFS superblocks and compressed-stream
signatures. The result says what the image IS as a container; it never selects a CPU architecture. A uImage header
carries a CPU field, which is reported as `uimage.architecture` (a hint from the vendor's build); the pipeline's
architecture decision is made later from the ELF files of the extracted root file system
(harness/architecture/detect_arch.py).

Code origin: _uimage_info, _trx_info and _validate_uimage_crc are multi-arch a9ad403 harness/architecture/firmware.py,
unchanged; identify() is new.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib
from typing import Any

sys.dont_write_bytecode = True


class FirmwareError(ValueError):
    pass


def _uimage_info(data: bytes) -> dict[str, Any] | None:
    if len(data) < 64 or data[:4] != b"\x27\x05\x19\x56":
        return None
    size = struct.unpack_from(">I", data, 12)[0]
    if size > len(data) - 64:
        raise FirmwareError(f"uImage payload size {size} exceeds input file")
    arch_code, comp = data[29], data[31]
    payload = data[64:64 + size]
    expected_crc = struct.unpack_from(">I", data, 24)[0]
    header = bytearray(data[:64])
    expected_header_crc = struct.unpack_from(">I", header, 4)[0]
    header[4:8] = b"\0\0\0\0"
    return {
        "kind": "uImage", "header_size": 64, "payload_size": size,
        "architecture_code": arch_code,
        "architecture": {5: "mips", 2: "arm", 3: "x86"}.get(arch_code, f"unknown-{arch_code}"),
        "compression_code": comp,
        "compression": {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma",
                        4: "lzo", 5: "lz4", 6: "zstd"}.get(comp, f"unknown-{comp}"),
        "name": data[32:64].split(b"\0", 1)[0].decode("ascii", errors="replace"),
        "header_crc_valid": (zlib.crc32(header) & 0xffffffff) == expected_header_crc,
        "data_crc_valid": (zlib.crc32(payload) & 0xffffffff) == expected_crc,
        "payload": payload,
    }


def _trx_info(data: bytes) -> dict[str, Any] | None:
    """Recognize a Broadcom TRX wrapper (at the start of `data`)."""
    if len(data) < 28 or data[:4] != b"HDR0":
        return None
    length, checksum = struct.unpack_from("<II", data, 4)
    flags_version = struct.unpack_from("<I", data, 12)[0]
    offsets = struct.unpack_from("<III", data, 16)
    if length < 28 or length > len(data):
        raise FirmwareError(f"TRX image length {length} is invalid for {len(data)} bytes of payload")
    if any(offset and (offset < 28 or offset >= length) for offset in offsets):
        raise FirmwareError("TRX image contains an invalid component offset")
    if (zlib.crc32(data[12:length]) ^ 0xffffffff) & 0xffffffff != checksum:
        raise FirmwareError("TRX image CRC mismatch")
    return {
        "kind": "TRX", "header_size": 28, "image_size": length,
        "crc32": checksum, "flags": flags_version & 0xffff,
        "version": flags_version >> 16, "component_offsets": list(offsets),
    }


def _validate_uimage_crc(image: dict[str, Any]) -> None:
    if not image.get("header_crc_valid", False):
        raise FirmwareError("uImage header CRC mismatch")
    if not image.get("data_crc_valid", False):
        raise FirmwareError("uImage payload CRC mismatch")


def _offsets(data: bytes, magic: bytes, limit: int = 32) -> list[int]:
    out, pos = [], data.find(magic)
    while pos >= 0 and len(out) < limit:
        out.append(pos)
        pos = data.find(magic, pos + 1)
    return out


def _newc_check(data: bytes, start: int = 0, max_entries: int = 200000) -> str | None:
    """None if a complete newc archive (070701/070702 headers with hex fields, names, through TRAILER!!!) starts at
    `start`; else the reason. Structure only: no file is written (extract.py does the full, path-safe parse)."""
    cur = start
    for _ in range(max_entries):
        h = data[cur:cur + 110]
        if len(h) < 110 or h[:6] not in (b"070701", b"070702"):
            return f"no newc header at 0x{cur:x}"
        try:
            fields = [int(h[p:p + 8], 16) for p in range(6, 110, 8)]
        except ValueError:
            return f"non-hex newc field at 0x{cur:x}"
        size, namesize = fields[6], fields[11]
        name_end = cur + 110 + namesize
        if namesize < 1 or name_end > len(data) or data[name_end - 1] != 0:
            return f"bad newc name at 0x{cur:x}"
        end = ((name_end + 3) & ~3) + size
        if end > len(data):
            return f"newc entry at 0x{cur:x} runs past the input"
        if data[cur + 110:name_end - 1] == b"TRAILER!!!":
            return None
        cur = (end + 3) & ~3
    return "newc archive too long"


_STREAMS = ((b"\x1f\x8b\x08", "gzip"), (b"\xfd7zXZ\x00", "xz"), (b"BZh", "bzip2"), (b"\x5d\x00\x00", "lzma"))


def identify_bytes(data: bytes) -> dict[str, Any]:
    """Describe the container layers of `data`. Never raises for malformed containers: problems are listed in
    `errors` and the container is then reported as not validated."""
    errors: list[str] = []
    chain: list[str] = []
    uimage = trx = None
    try:
        uimage = _uimage_info(data)
    except FirmwareError as exc:
        errors.append(f"uImage: {exc}")
    if uimage:
        if not uimage["header_crc_valid"]:
            errors.append("uImage header CRC mismatch")
        if not uimage["data_crc_valid"]:
            errors.append("uImage payload CRC mismatch")
        chain.append("uImage")
        try:
            trx = _trx_info(uimage["payload"])
        except FirmwareError as exc:
            errors.append(f"TRX inside uImage payload: {exc}")
        if trx:
            trx["location"] = "uImage payload"
            chain.append("TRX")
        else:
            chain.append(f"{uimage['compression']} payload")
    else:
        try:
            trx = _trx_info(data)
        except FirmwareError as exc:
            errors.append(f"TRX: {exc}")
        if trx:
            trx["location"] = "top level"
            chain.append("TRX")
    cpio = sorted(_offsets(data, b"070701") + _offsets(data, b"070702"))
    squash_le, squash_be = _offsets(data, b"hsqs"), _offsets(data, b"sqsh")
    streams = {"gzip": len(_offsets(data, b"\x1f\x8b\x08")), "xz": len(_offsets(data, b"\xfd7zXZ\x00")),
               "bzip2": len(_offsets(data, b"BZh9")) + len(_offsets(data, b"BZh1"))}
    if not chain:
        stream = next((name for magic, name in _STREAMS if data.startswith(magic)), None)
        if cpio and cpio[0] == 0:
            why = _newc_check(data)
            if why:
                errors.append(f"newc CPIO magic at offset 0 but not a complete archive: {why}")
            chain.append("newc CPIO")
        elif stream:
            chain.append(f"{stream} stream (compressed; contents identified during extraction)")
        elif (squash_le and squash_le[0] == 0) or (squash_be and squash_be[0] == 0):
            chain.append("SquashFS")
        elif squash_le or squash_be or cpio:
            chain.append("raw (no container header; embedded file-system signatures)")
        else:
            chain.append("unknown")
    container = chain[0].split(" (")[0]
    return {
        "container": container,
        "container_chain": " -> ".join(chain),
        # validated = the outer container's own checks passed (uImage/TRX CRCs, newc structure); a bare compressed
        # stream, raw signatures or an unknown blob are never "validated" here
        "validated": not errors and container in ("uImage", "TRX", "newc CPIO", "SquashFS"),
        "uimage": ({k: v for k, v in uimage.items() if k != "payload"} if uimage else None),
        "trx": trx,
        "cpio_signature_offsets": cpio[:32],
        "squashfs_le_signature_offsets": squash_le,
        "squashfs_be_signature_offsets": squash_be,
        "compressed_stream_signatures": streams,
        "cpu_hint_from_container": (uimage or {}).get("architecture"),
        "cpu_hint_note": "the uImage CPU field is a vendor build hint; the pipeline's architecture comes from the "
                         "ELF files of the extracted root file system",
        "errors": errors,
    }


def identify(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    data = p.read_bytes()
    result = identify_bytes(data)
    result.update({"input": str(p), "input_size": len(data), "input_sha256": hashlib.sha256(data).hexdigest()})
    return result


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) not in (1, 2):
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    result = identify(argv[0])
    text = json.dumps(result, indent=2) + "\n"
    if len(argv) == 2:
        Path(argv[1]).write_text(text, encoding="utf-8")
    print(f"format: {result['container_chain']}  (validated: {'yes' if result['validated'] else 'no'}"
          f"{'; ' + '; '.join(result['errors']) if result['errors'] else ''})")
    if result["cpu_hint_from_container"]:
        print(f"format: container CPU field: {result['cpu_hint_from_container']} (hint only)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
