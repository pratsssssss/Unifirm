#!/usr/bin/env python3
"""compare.py <camp dir> <cov dir>: arm A vs arm B over repeats. fuzzer_stats (all instances of a campaign together)
and replay coverage (<cov dir>/<campaign>.json from cover.sh). Two-sided exact Mann-Whitney U and Vargha-Delaney A12
(B > A). With 3 repeats per arm the smallest possible two-sided p is 0.1: read p as "all B runs above all A runs",
not as significance at 0.05."""
import glob, itertools, json, os, statistics, sys

CAMP, COV = sys.argv[1:3]


def stats(d):
    v = {"execs_per_sec": 0.0, "edges_found": 0, "saved_crashes": 0, "corpus_count": 0, "execs_done": 0}
    for f in glob.glob(os.path.join(d, "*", "fuzzer_stats")):
        kv = dict(l.split(":", 1) for l in open(f) if ":" in l)
        kv = {k.strip(): x.strip() for k, x in kv.items()}
        v["execs_per_sec"] += float(kv["execs_per_sec"]); v["execs_done"] += int(kv["execs_done"])
        v["saved_crashes"] += int(kv["saved_crashes"])
        v["edges_found"] = max(v["edges_found"], int(kv["edges_found"])); v["corpus_count"] += int(kv["corpus_count"])
    return v


def mwu(a, b):
    """exact two-sided Mann-Whitney U p-value (ties counted 0.5)."""
    def u(x, y): return sum((xi > yi) + 0.5 * (xi == yi) for xi in x for yi in y)
    obs = u(b, a); allv = a + b; n = len(b); us = []
    for idx in itertools.combinations(range(len(allv)), n):
        bb = [allv[i] for i in idx]; aa = [allv[i] for i in range(len(allv)) if i not in idx]; us.append(u(bb, aa))
    mid = len(a) * len(b) / 2
    p = sum(1 for x in us if abs(x - mid) >= abs(obs - mid) - 1e-9) / len(us)
    return obs / (len(a) * len(b)), p


rows = {}
for d in sorted(glob.glob(os.path.join(CAMP, "[AB]*"))):
    n = os.path.basename(d)
    r = stats(d)
    cj = os.path.join(COV, n + ".json")
    if os.path.exists(cj):
        c = json.load(open(cj))
        r.update(httpd_code=c["httpd"]["code_pct"], reachable=c["httpd"]["reachable_pct"],
                 libcommon=c["libcommon"]["code_pct"], libCfm=c["libCfm"]["code_pct"],
                 handlers=int(c["handlers"].split("/")[0]), sinks=int(c["sinks"].split("/")[0]),
                 sinks_cmd=int(c["sinks_cmd"].split("/")[0]), inputs=c["inputs"])
    rows[n] = r
keys = ["httpd_code", "reachable", "handlers", "sinks", "sinks_cmd", "libcommon", "libCfm", "edges_found",
        "execs_per_sec", "saved_crashes", "corpus_count"]
print("| run | " + " | ".join(keys) + " |"); print("|---" * (len(keys) + 1) + "|")
for n, r in rows.items():
    print(f"| {n} | " + " | ".join(str(round(r[k], 1)) if isinstance(r.get(k), float) else str(r.get(k, "-")) for k in keys) + " |")
print()
print("| metric | A median (runs) | B median (runs) | B/A | A12 (B>A) | MWU p (two-sided) |"); print("|---|---|---|---|---|---|")
for k in keys:
    a = [r[k] for n, r in rows.items() if n.startswith("A") and k in r]
    b = [r[k] for n, r in rows.items() if n.startswith("B") and k in r]
    if not a or not b: continue
    ma, mb = statistics.median(a), statistics.median(b)
    a12, p = mwu(a, b)
    print(f"| {k} | {ma:g} ({', '.join(f'{x:g}' for x in a)}) | {mb:g} ({', '.join(f'{x:g}' for x in b)}) | "
          f"{(mb / ma if ma else float('nan')):.2f} | {a12:.2f} | {p:.2f} |")
