#!/usr/bin/env python3
"""Decode a web server's handler table: runs of (name string pointer, function pointer) pairs in the data segment.

    python3 -I engine/static_analysis/handler_table.py <ELF> <routes.tsv> [suffix ...]

Used by rctriage (stage rctriage) for images that do not register routes by calls (nvram adapter httpd: "xxx.cgi" ->
handler; cgi adapter cgibin: argv[0] name "hedwig.cgi" -> handler). A run is >= 8 consecutive entries (stride 8 or 12/16
with the pair first) whose first word points at a printable NUL-terminated string and whose second word points into
an executable segment at a 4-byte boundary. Only names ending in one of the suffixes are kept (default .cgi .htm
.html .asp .xml .php and names without a dot). Writes route <TAB> static:0x<handler>; no guessing beyond the table.
"""
import re
import struct
import sys

p, out = sys.argv[1], sys.argv[2]
SUF = tuple(sys.argv[3:]) or (".cgi", ".htm", ".html", ".asp", ".xml", ".php")
b = open(p, "rb").read()
assert b[:4] == b"\x7fELF" and b[4] == 1 and b[5] == 1, "ELF32 little-endian only"
phoff, = struct.unpack_from("<I", b, 0x1c)
phent, phnum = struct.unpack_from("<HH", b, 0x2a)
segs = []
for i in range(phnum):
    t, off, va, _, fsz, msz, fl, _ = struct.unpack_from("<8I", b, phoff + i * phent)
    if t == 1:
        segs.append((va, off, fsz, fl))
X = [(va, va + fsz) for va, off, fsz, fl in segs if fl & 1]


def foff(v):
    for va, off, fsz, _ in segs:
        if va <= v < va + fsz:
            return v - va + off
    return None


def cstr(v):
    o = foff(v)
    if o is None:
        return None
    e = b.find(b"\0", o, o + 96)
    s = b[o:e] if e > o else b""
    return s.decode("latin-1") if s and re.fullmatch(rb"[\x21-\x7e]{1,80}", s) else None


def code(v):
    return v % 4 == 0 and any(a <= v < z for a, z in X)


def name_ok(n):
    return n.endswith(SUF) or ("." not in n and re.fullmatch(r"[A-Za-z_][\w\-/]{1,63}", n))


rows = {}
for va, off, fsz, fl in segs:
    if fl & 1:
        continue                                  # tables live in the data segment
    for stride in (8, 12, 16):
        i = off
        while i + 8 <= off + fsz:
            run = []
            j = i
            while j + 8 <= off + fsz:
                n, f = struct.unpack_from("<II", b, j)
                s = cstr(n)
                if s is None or not code(f):
                    break
                run.append((s, f))
                j += stride
            if len(run) >= 8:
                for s, f in run:
                    if name_ok(s):
                        rows.setdefault(s, f)
                i = j
            else:
                i += 4
open(out, "w").write("".join(f"{r}\tstatic:0x{f:x}\n" for r, f in sorted(rows.items())))
print(f"{len(rows)} routes from the handler table of {p}")
