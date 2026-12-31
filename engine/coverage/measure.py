#!/usr/bin/env python3
"""measure.py <layer2 out> <routes.tsv> <guest maps> <name>=<cov dir> ...: real coverage of a corpus replay.

Coverage = bytes of code inside layer2's function list that ran (replay.sh .cov files), per module. Also: route
handlers entered (handler entry block ran), sink call sites that ran (layer2 sinks.json), and share of the code that is
statically reachable from the route handlers. Module load bases come from a guest maps dump (HARNESS_DUMPMAPS or
AFL_QEMU_DEBUG_MAPS output); ET_EXEC modules use base 0. Prints one JSON line per corpus; writes <name>.json next to
each cov dir.
"""
import collections, glob, json, os, re, struct, sys

L2, ROUTES, MAPS = sys.argv[1:4]
MODS = {}
for f in sorted(os.listdir(L2)):
    if f.endswith(".json") and f not in ("grammar.json", "sinks.json"):
        d = json.load(open(os.path.join(L2, f)))
        if isinstance(d, dict) and "edges" in d: MODS[f[:-5]] = d
BASE = {}
maps = [l.split() for l in open(MAPS) if re.match(r"^[0-9a-f]+-[0-9a-f]+ r-xp", l)]
for n, d in MODS.items():
    if d.get("etype") == "ET_EXEC": BASE[n] = 0; continue
    b = os.path.basename(d["path"])
    hit = [int(x[0].split("-")[0], 16) for x in maps if len(x) >= 6 and os.path.basename(x[5]) == b]
    if hit: BASE[n] = hit[0]
MODS = {n: d for n, d in MODS.items() if n in BASE}
SRV = next(n for n, d in MODS.items() if d.get("etype") == "ET_EXEC") if any(d.get("etype") == "ET_EXEC" for d in MODS.values()) else next(iter(MODS))
FUN = {m: sorted((int(a, 16) + BASE[m], v["size"]) for a, v in d["functions"].items()) for m, d in MODS.items()}
TOT = {m: sum(s for _, s in FUN[m]) for m in MODS}
SPAN = {m: (FUN[m][0][0], FUN[m][-1][0] + FUN[m][-1][1]) for m in MODS}
fsize = {(m, a): s for m in MODS for a, s in FUN[m]}
# route handlers: <route>\t<handler name or sub_<hex>>
name2addr = {v["name"]: int(a, 16) for a, v in MODS[SRV]["functions"].items()}
name2addr.update({n: int(a, 16) for n, a in MODS[SRV]["exports"].items()})
HAND = {}
for l in open(ROUTES):
    p = l.rstrip("\n").split("\t")
    if len(p) < 2: continue
    h = p[1]
    a = int(h[4:], 16) if h.startswith("sub_") else int(h[9:], 16) if h.startswith("static:0x") else name2addr.get(h)
    if a is not None: HAND[a] = h
# call graph over all modules (import -> export of another module)
exp = {}
for m, d in MODS.items():
    if m != SRV:
        for n, a in d["exports"].items(): exp.setdefault(n, (m, int(a, 16) + BASE[m]))
cg = collections.defaultdict(set)
for m, d in MODS.items():
    for c, t in d["edges"]:
        s = (m, int(c, 16) + BASE[m])
        if t.startswith("local:"): cg[s].add((m, int(t[6:], 16) + BASE[m]))
        elif t.startswith("import:") and t[7:] in exp: cg[s].add(exp[t[7:]])
seen, st = set(), [(SRV, a) for a in HAND]
while st:
    x = st.pop()
    if x in seen: continue
    seen.add(x); st.extend(cg.get(x, ()))
RB = {m: sum(fsize.get(x, 0) for x in seen if x[0] == m) for m in MODS}
SK = [(int(s["callsite_off"], 16) + BASE[s["module"]], s) for s in json.load(open(os.path.join(L2, "sinks.json"))) if s["module"] in BASE]


def measure(name, d):
    ranges, per = set(), []
    for f in glob.glob(os.path.join(d, "*.cov")):
        b = open(f, "rb").read()
        r = {struct.unpack_from("<II", b, i) for i in range(0, len(b) - 7, 8)}
        ranges |= r; per.append({s for s, _ in r})
    bm = {m: bytearray(SPAN[m][1] - SPAN[m][0]) for m in MODS}
    for s, e in ranges:
        for m in MODS:
            lo, hi = SPAN[m]
            if s < hi and e > lo:
                a, z = max(s, lo) - lo, min(e, hi) - lo; bm[m][a:z] = b"\1" * (z - a)
    out = {"corpus": name, "inputs": len(per)}
    for m in MODS:
        lo = SPAN[m][0]; cov = rc = 0
        for a, s in FUN[m]:
            c = sum(bm[m][a - lo:a - lo + s]); cov += c
            if (m, a) in seen: rc += c
        out[m] = {"code_pct": round(100 * cov / TOT[m], 2), "bytes": cov,
                  "reachable_pct": round(100 * rc / max(1, RB[m]), 2)}
    starts = set().union(*per) if per else set()
    hit = sorted(h for a, h in HAND.items() if a in starts)
    out["handlers"] = f"{len(hit)}/{len(HAND)}"
    def sk(pred):
        sel = [a for a, s in SK if pred(s)]
        n = 0
        for a in sel:
            m = next(m for m in MODS if SPAN[m][0] <= a < SPAN[m][1]) if any(SPAN[m][0] <= a < SPAN[m][1] for m in MODS) else None
            n += bool(m and bm[m][a - SPAN[m][0]])
        return f"{n}/{len(sel)}"
    out["sinks"] = sk(lambda s: True)
    out["sinks_cmd"] = sk(lambda s: s.get("cmd_exec"))
    json.dump(dict(out, handlers_hit=hit), open(d.rstrip("/") + ".json", "w"), indent=1)
    return out


if __name__ == "__main__":
    print(json.dumps({"denominators": {"code_bytes": TOT, "reachable_bytes": RB, "route_handlers": len(HAND), "sinks": len(SK)}}))
    for a in sys.argv[4:]:
        n, d = a.split("=", 1)
        print(json.dumps(measure(n, d)))
