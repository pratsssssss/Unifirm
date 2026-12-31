#!/usr/bin/env python3
"""flash adapter fix-up of target.env, run after harness/web_harness/detect_target.py (ADAPTER=flash).

    python3 -I harness/adapters/flash/detect.py <rootfs> <target.env> <firmware file>

Covers routers whose web server is one big httpd that reads its partition table and settings
straight from flash. The firmware file holds
a "fwup-ptn" table (where each partition sits in the file) and a "partition" table (where each
partition sits in flash). This script builds a 16 MiB flash image from them (0_unpack/flash.bin) for
the harness's flash emulation (harness/adapters/flash/flash.c, HARNESS_FLASH). Exit 3 = not this kind of image
(for example OpenWrt-style uhttpd + LuCI images, which detect_target.py already refuses).
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "engine", "static_analysis"))
from envfile import read_env, write_env  # noqa: E402

root, out, fw = sys.argv[1], sys.argv[2], sys.argv[3]
env = read_env(out)
if env.get("PROFILE") != "generic":
    print(f"flash: detect gave PROFILE={env.get('PROFILE') or '-'} ({env.get('REASON') or 'see detect.log'}); "
          "ADAPTER=flash needs an ARM uClibc image whose web server is one httpd program", file=sys.stderr)
    sys.exit(3)

data = open(fw, "rb").read()
FW = re.compile(rb"fwup-ptn ([\w-]+) base 0x([0-9a-fA-F]+) size 0x([0-9a-fA-F]+)")
PT = re.compile(rb"partition ([\w-]+) base 0x([0-9a-fA-F]+) size 0x([0-9a-fA-F]+)")
m = FW.search(data)
if not m:
    print("flash: no fwup-ptn table in the firmware file (not a flash-partition image)", file=sys.stderr)
    sys.exit(3)
start = m.start()                                   # fwup-ptn bases count from the table itself
fwup = {n.decode(): (start + int(b, 16), int(s, 16)) for n, b, s in FW.findall(data)}
if "partition-table" not in fwup:
    print("flash: fwup-ptn table has no partition-table entry", file=sys.stderr)
    sys.exit(3)
pb, ps = fwup["partition-table"]
flash_map = {n.decode(): (int(b, 16), int(s, 16)) for n, b, s in PT.findall(data[pb:pb + ps])}
size = max(b + s for b, s in flash_map.values()) if flash_map else 0
size = max(size, 1 << 24)
flash = bytearray(b"\xff" * size)
placed = []
for name, (fb, fs) in fwup.items():
    if name in flash_map:
        b, s = flash_map[name]
        chunk = data[fb:fb + min(fs, s)]
        if name == "partition-table" and chunk[4:13] == b"partition":
            # flash form = u32 BE length, u32 0, then the file's chunk as is (4-byte header + text + NUL).
            # httpd reads the length, reads that many bytes from +8, and its parser (nm_lib_parsePtnIndexFile,
            # called from 0x9d5b0) starts at buffer + 4, i.e. at the text. Length counts the NUL: the buffer is
            # not cleared and the parser copies 2001 bytes.
            body = chunk[:4] + chunk[4:].split(b"\0", 1)[0] + b"\0"
            chunk = struct.pack(">II", len(body), 0) + body
        flash[b:b + len(chunk)] = chunk
        placed.append(name)
fpath = os.path.join(os.path.dirname(os.path.abspath(out)), "flash.bin")
open(fpath, "wb").write(flash)

# flash driver: the device the server opens (detect made an empty stub for it)
httpd = open(os.path.join(root, env["TARGET"].lstrip("/")), "rb").read()
dev = next((d.decode() for d in re.findall(rb"/dev/[\w]*flash[\w]*", httpd)), "")
env["ADAPTER"] = "flash"
env["FLASH_FILE"] = fpath
env["FLASH_DEV"] = dev
write_env(out, env, "harness/adapters/flash/detect.py")
print(f"flash: flash image {fpath} ({size >> 20} MiB): {' '.join(placed)}; "
      f"flash partitions: {len(flash_map)}; driver {dev or '?'}")
