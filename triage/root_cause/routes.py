#!/usr/bin/env python3
"""Extract the /goform route -> handler table from httpd (static, no symbols needed for the calls).
httpd registers every form with websFormDefine(name, fn) = call to 0x1721c, where (PIC code)
  r0 = GOT + literal          (route string)
  r1 = *(GOT + literal2)      (GOT slot, filled by a relocation for the handler symbol)
Writes triage/root_cause/routes.tsv: route <tab> handler. Run in unifirm: python3 triage/root_cause/routes.py [httpd] [out].
websFormDefine is not exported: 0x1721c is its address in AC15 V15.03.05.18. For another httpd (or ROUTES_DEFINE=auto)
the five most-called non-PLT functions are tried and the one that yields the most parsed routes is used."""
import collections, re, struct, subprocess
import os, sys
P = sys.argv[1] if len(sys.argv) > 1 else "/core/rootfs/bin/httpd"
OUTF = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "routes.tsv")
DEFINE = os.environ.get("ROUTES_DEFINE", "0x1721c")
b = open(P, "rb").read()
segs = []
for l in subprocess.run(["arm-linux-gnueabi-readelf", "-lW", P], capture_output=True, text=True).stdout.splitlines():
    f = l.split()
    if f and f[0] == "LOAD":
        segs.append((int(f[2], 16), int(f[1], 16), int(f[4], 16)))
off = lambda v: next((v - a + o for a, o, n in segs if a <= v < a + n), None)
word = lambda v: struct.unpack("<I", b[off(v):off(v) + 4])[0]
cstr = lambda v: b[off(v):b.index(b"\0", off(v))].decode("latin-1")
sec = subprocess.run(["arm-linux-gnueabi-readelf", "-SW", P], capture_output=True, text=True).stdout
got = [int(l.split()[3], 16) for l in sec.splitlines() if " .got " in l][0]
rel = {}
for l in subprocess.run(["arm-linux-gnueabi-readelf", "-rW", P], capture_output=True, text=True).stdout.splitlines():
    f = l.split()
    if len(f) >= 5 and re.fullmatch(r"[0-9a-f]{8}", f[0]):
        rel[int(f[0], 16)] = f[4]
dis = subprocess.run(["arm-linux-gnueabi-objdump", "-d", P], capture_output=True, text=True).stdout.splitlines()
ins = []
for l in dis:
    m = re.match(r"\s+([0-9a-f]+):\s+[0-9a-f]{8}\s+(.*)", l)
    if m:
        ins.append((int(m.group(1), 16), m.group(2)))
lit = lambda t: int(re.search(r"@ ([0-9a-f]+)", t).group(1), 16)


def extract(DEFINE):
  rows = []
  for i, (a, t) in enumerate(ins):
    if not re.match(rf"bl\s+{DEFINE:x}\b", t):
        continue
    w = [x for x in ins[max(0, i - 40):i] if re.match(r"[a-z]", x[1])]

    def src(arg):
        """value of r0/r1 at the call: follow mov rA, rX back to 'add rX, r4, rX' or 'ldr rX, [r4, rX]'"""
        k = max(n for n in range(len(w)) if re.match(rf"mov\t{arg}, (r\d+)", w[n][1]))
        reg = re.match(rf"mov\t{arg}, (r\d+)", w[k][1]).group(1)
        for n in range(k - 1, -1, -1):
            t = w[n][1]
            if t.startswith(f"add\t{reg}, r4, {reg}") or t.startswith(f"ldr\t{reg}, [r4, {reg}]"):
                via_slot = t.startswith("ldr")
                for q in range(n - 1, -1, -1):
                    if w[q][1].startswith(f"ldr\t{reg}, [pc"):
                        return via_slot, (got + word(lit(w[q][1]))) & 0xffffffff
        raise ValueError("pattern")
    try:
        _, rs = src("r0")
        route = cstr(rs)
        slot_kind, v = src("r1")
        handler = rel.get(v, f"0x{word(v):x}") if slot_kind else f"static:0x{v:x}"
        rows.append((route, handler))
    except Exception as e:
        rows.append((f"?@{a:x}", str(e)))
  return rows


def good(rows):
    return sum(1 for r, h in rows if not r.startswith("?") and re.fullmatch(r"[\x21-\x7e]{1,64}", r))


rows = extract(int(DEFINE, 16)) if DEFINE != "auto" else []
if good(rows) < 10:
    plt = [int(l.split()[3], 16) for l in sec.splitlines() if " .plt " in l]
    calls = collections.Counter(int(m.group(1), 16) for _, t in ins for m in [re.match(r"bl\s+([0-9a-f]+)\b", t)] if m)
    best = rows
    for tgt, _ in calls.most_common(12)[:5] if not plt else [c for c in calls.most_common(40)
                                                              if not (plt[0] <= c[0] < plt[0] + 0x10000)][:5]:
        try:
            r = extract(tgt)
        except Exception:
            continue
        if good(r) > good(best):
            best, DEFINE = r, hex(tgt)
    rows = best
open(OUTF, "w").write("".join(f"{r}\t{h}\n" for r, h in rows))
print(len(rows), "routes;", sum(1 for r in rows if r[0].startswith("?")), "unparsed")
