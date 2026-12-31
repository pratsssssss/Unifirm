#!/usr/bin/env python3
"""Deterministic generator of the seed corpora of the local-input adapters fwtool and busybox_tar
(harness/architecture/targets.py). The generated files are committed; this script documents how they were made and
lets a test check that they are unchanged:

    python3 -I harness/architecture/corpora/make_corpora.py <out dir>      writes <out>/fwtool, <out>/busybox_tar

Seed names: valid-* must be accepted by the target (exit 0; used by run_local.sh's adapter self-check), malformed-*
must be rejected cleanly (nonzero exit, no crash). No seed is a known crashing input.

fwtool (OpenWrt firmware metadata/signature trailer, fwimage.h): payload, then blocks of
    [fwimage_header {u32 version, u32 flags} + data]  (metadata, type 1)   or   [data]  (signature, type 0)
each followed by a 16-byte trailer {"FWx0", u32 crc32, u8 type, u8 pad[3], u32 size} (big-endian), size = block length
+ 16, crc32 = reflected CRC-32 with initial value 0xffffffff and no final XOR over every byte before that trailer
(zlib.crc32(prefix) ^ 0xffffffff). The device reads it with `fwtool -q -i <out> <image>` (lib/upgrade/fwtool.sh).

busybox_tar: gzip-compressed tar archives as uploaded for a configuration restore (LuCI flash.js runs
`tar -tzf /tmp/backup.tar.gz`, sysupgrade -r runs `tar -xzf`). Seeds compressed with gzip level 0 keep the tar
headers verbatim inside the deflate stream, so that byte-level mutation reaches the tar header parser; level-9 seeds
exercise inflate. All metadata (mtime, uid, gzip header time/name) is fixed.
"""
from __future__ import annotations
import gzip
import io
import json
from pathlib import Path
import struct
import sys
import tarfile
import zlib

MAGIC = b"FWx0"


def fw_crc(prefix: bytes) -> int:
    return zlib.crc32(prefix) ^ 0xffffffff


def fw_block(image: bytes, data: bytes, typ: int, size: int | None = None, crc: int | None = None,
             magic: bytes = MAGIC) -> bytes:
    body = image + data
    size = len(data) + 16 if size is None else size
    crc = fw_crc(body) if crc is None else crc
    return body + magic + struct.pack(">I", crc) + bytes([typ, 0, 0, 0]) + struct.pack(">I", size)


def fw_metadata(image: bytes, meta: dict, version: int = 0) -> bytes:
    return fw_block(image, struct.pack("<II", version, 0) + json.dumps(meta, sort_keys=True).encode(), 1)


def fwtool_seeds() -> dict[str, bytes]:
    payload = bytes(range(256)) * 2                                  # stands in for kernel + rootfs
    meta = {"metadata_version": "1.1", "compat_version": "1.0", "supported_devices": ["example,device"],
            "version": {"dist": "OpenWrt", "version": "SNAPSHOT", "revision": "r0", "target": "example/generic",
                        "board": "example_device"}}
    sig = b"untrusted comment: signed by key 0000000000000000\nRWQAAAAAAAAAAA==\n"
    s = {
        "valid-metadata.bin": fw_metadata(payload, meta),
        "valid-metadata-signature.bin": fw_block(fw_metadata(payload, meta), sig, 0),
        "malformed-metadata-no-payload.bin": fw_metadata(b"", {"supported_devices": []}),   # fwtool needs >= 1 byte before the block
        "valid-metadata-be-header.bin": fw_block(payload, struct.pack(">II", 0, 0) + b"{}", 1),
    }
    good = s["valid-metadata.bin"]
    s["malformed-no-trailer.bin"] = payload
    s["malformed-bad-magic.bin"] = fw_block(payload, struct.pack("<II", 0, 0) + b"{}", 1, magic=b"FWx1")
    s["malformed-bad-crc.bin"] = good[:-12] + struct.pack(">I", fw_crc(good[:-16]) ^ 1) + good[-8:]
    s["malformed-size-too-large.bin"] = fw_block(payload, struct.pack("<II", 0, 0) + b"{}", 1, size=0x9000)
    s["malformed-size-past-start.bin"] = fw_block(b"", struct.pack("<II", 0, 0) + b"{}", 1, size=0x4000)
    s["malformed-metadata-version.bin"] = fw_metadata(payload, meta, version=1)
    s["malformed-signature-only.bin"] = fw_block(payload, sig, 0)
    s["malformed-truncated-trailer.bin"] = good[:-6]
    s["malformed-unknown-type.bin"] = fw_block(payload, b"x" * 8, 7)
    return s


UCI_NETWORK = b"""config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.1.1'
\toption netmask '255.255.255.0'
\tlist dns '192.168.1.254'
"""


def tar_bytes(entries: list[tuple], fmt: int) -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=fmt) as t:
        for e in entries:
            kind, name = e[0], e[1]
            ti = tarfile.TarInfo(name)
            ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = 1700000000, 0, 0, "root", "root"
            data = None
            if kind == "dir":
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
            elif kind == "file":
                data = e[2]
                ti.size, ti.mode = len(data), 0o644
            elif kind == "sym":
                ti.type, ti.linkname, ti.mode = tarfile.SYMTYPE, e[2], 0o777
            elif kind == "hard":
                ti.type, ti.linkname, ti.mode = tarfile.LNKTYPE, e[2], 0o644
            elif kind == "fifo":
                ti.type, ti.mode = tarfile.FIFOTYPE, 0o644
            t.addfile(ti, io.BytesIO(data) if data is not None else None)
    return bio.getvalue()


def gz(data: bytes, level: int) -> bytes:
    bio = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=bio, compresslevel=level, mtime=0) as g:
        g.write(data)
    return bio.getvalue()


def tar_checksum_fix(block: bytearray) -> None:
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)


def busybox_tar_seeds() -> dict[str, bytes]:
    backup = [("dir", "etc/"), ("dir", "etc/config/"), ("file", "etc/config/network", UCI_NETWORK),
              ("file", "etc/config/system", b"config system\n\toption hostname 'OpenWrt'\n"),
              ("file", "etc/passwd", b"root:x:0:0:root:/root:/bin/ash\n"),
              ("file", "etc/sysupgrade.conf", b"## This file contains files and directories that should\n"),
              ("dir", "etc/dropbear/"), ("file", "etc/dropbear/authorized_keys", b"")]
    longname = "etc/" + "/".join(["d" * 40] * 3) + "/file-with-a-long-name.conf"
    special = [("dir", "etc/"), ("file", longname, b"x" * 700), ("sym", "etc/localtime", "/tmp/localtime"),
               ("hard", "etc/hard", longname), ("fifo", "etc/fifo")]
    t_ustar = tar_bytes(backup, tarfile.USTAR_FORMAT)
    s = {
        "valid-backup-ustar-l9.tgz": gz(t_ustar, 9),
        "valid-backup-ustar-l0.tgz": gz(t_ustar, 0),
        "valid-gnu-longname-l0.tgz": gz(tar_bytes(special, tarfile.GNU_FORMAT), 0),
        "valid-pax-l0.tgz": gz(tar_bytes(special, tarfile.PAX_FORMAT), 0),
        "valid-empty-archive.tgz": gz(b"\0" * 1024, 9),
    }
    bad = bytearray(t_ustar)
    bad[148:156] = b"0000000\0"                                       # header checksum wrong
    s["malformed-tar-checksum-l0.tgz"] = gz(bytes(bad), 0)
    big = bytearray(t_ustar)               # 3rd header (etc/config/network): size 8 GiB-1, valid header checksum
    off = 512 * 2
    blk = bytearray(big[off:off + 512])
    blk[124:136] = b"77777777777\0"
    tar_checksum_fix(blk)
    big[off:off + 512] = blk
    s["malformed-tar-size-huge-l0.tgz"] = gz(bytes(big), 0)
    g9 = s["valid-backup-ustar-l9.tgz"]
    s["malformed-gzip-truncated.tgz"] = g9[:len(g9) // 2]
    s["malformed-gzip-crc.tgz"] = g9[:-8] + struct.pack("<I", (zlib.crc32(t_ustar) ^ 1) & 0xffffffff) + g9[-4:]
    s["malformed-gzip-bad-method.tgz"] = g9[:2] + b"\x07" + g9[3:]
    s["malformed-tar-truncated-l0.tgz"] = gz(t_ustar[:512 * 3 + 100], 0)
    s["malformed-not-gzip.tar"] = t_ustar
    return s


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[0])
    for name, seeds in (("fwtool", fwtool_seeds()), ("busybox_tar", busybox_tar_seeds())):
        d = out / name
        d.mkdir(parents=True, exist_ok=True)
        for fn, data in sorted(seeds.items()):
            (d / fn).write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
