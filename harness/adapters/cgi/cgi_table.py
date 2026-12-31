#!/usr/bin/env python3
"""cgibin argv[0] dispatch -> route table for rctriage.

    python3 -I harness/adapters/cgi/cgi_table.py <cgibin> <routes.tsv>

cgibin's main takes basename(argv[0]) and compares it with each CGI name in turn:
    movw r1, #lo ; movt r1, #hi ; bl strcmp@plt ; ... bne next ; ... bl <handler>
Each name string (r1 at the strcmp) is paired with the first direct call that follows, before the next strcmp.
Only the dispatch function is read: from its strrchr(argv[0], '/') call to the next function prologue.
Reads arm-linux-gnueabi-objdump output.
"""
import re
import subprocess
import sys

p, out = sys.argv[1], sys.argv[2]
b = open(p, "rb").read()
segs = []
for l in subprocess.run(["arm-linux-gnueabi-readelf", "-lW", p], capture_output=True, text=True).stdout.splitlines():
    f = l.split()
    if f and f[0] == "LOAD":
        segs.append((int(f[2], 16), int(f[1], 16), int(f[4], 16)))


def cstr(v):
    for a, o, n in segs:
        if a <= v < a + n:
            s = b[v - a + o:b.find(b"\0", v - a + o)]
            return s.decode("latin-1") if re.fullmatch(rb"[\x21-\x7e]{1,64}", s) else None
    return None


dis = subprocess.run(["arm-linux-gnueabi-objdump", "-d", p], capture_output=True, text=True).stdout.splitlines()
reg, pending, rows, inside = {}, None, {}, False
for l in dis:
    m = re.match(r"\s+([0-9a-f]+):\s+[0-9a-f]{8}\s+(\S+)\s*(.*)", l)
    if not m:
        continue
    op, args = m.group(2), m.group(3)
    if not inside:
        inside = op == "bl" and "<strrchr@plt>" in args
        continue
    if op == "push" and "lr" in args:
        break
    mw = re.match(r"(r\d+), #(\d+)", args)
    if op == "movw" and mw:
        reg[mw.group(1)] = int(mw.group(2))
    elif op == "movt" and mw and mw.group(1) in reg:
        reg[mw.group(1)] = (reg[mw.group(1)] & 0xffff) | (int(mw.group(2)) << 16)
    elif op == "bl":
        t = re.match(r"([0-9a-f]+) <([^>]*)>", args)
        if not t:
            continue
        if t.group(2).startswith("strcmp@plt"):
            s = cstr(reg.get("r1", 0))
            pending = s if s and (s.endswith(".cgi") or re.fullmatch(r"[A-Za-z0-9_]{3,32}", s)) else None
        elif "@plt" not in t.group(2) and pending:
            rows.setdefault(pending, int(t.group(1), 16))
            pending = None
        reg = {}
open(out, "w").write("".join(f"{r}\tstatic:0x{f:x}\n" for r, f in sorted(rows.items())))
print(f"{len(rows)} routes from cgibin's argv[0] dispatch")
