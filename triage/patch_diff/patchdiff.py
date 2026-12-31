#!/usr/bin/env python3
"""patchdiff: compare a NEW firmware run with an OLD run of the same product.
  python3 patchdiff.py --old <old run folder> --new <new run folder> --work <dir> --out <dir> --code <code folder>
Runs inside the image. Output (in --out): files_changed.csv, funcs.csv, routes_diff.csv, candidates.csv,
version_matrix.csv, summary.txt, README.txt.
Parts: A file diff (md5), B httpd diff (exported functions + route table, fingerprint = imported calls),
C ranking of changed functions, D replay of findings on both versions with a verdict."""
import argparse, csv, collections, glob, hashlib, os, re, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--old", required=True); ap.add_argument("--new", required=True)
ap.add_argument("--work", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--code", default="/work"); ap.add_argument("--old-name", default="")
A = ap.parse_args()
BUDGET = int(os.environ.get("PATCHDIFF_SECS", "300"))
RTO = int(os.environ.get("PATCHDIFF_REPLAY_TIMEOUT", "10"))
T0 = time.time()
os.makedirs(A.work, exist_ok=True); os.makedirs(A.out, exist_ok=True)
left = lambda: BUDGET - (time.time() - T0)
sh = lambda *c, **k: subprocess.run(c, capture_output=True, text=True, **k).stdout


def load_run(p):
    """new layout (work/, findings/) and old layout (0_unpack/, RESULT/)"""
    d = {"path": p}
    for rf in ("work/0_unpack/rootfs", "0_unpack/rootfs"):
        if os.path.isdir(os.path.join(p, rf)): d["rootfs"] = os.path.join(p, rf); break
    else: sys.exit(f"no rootfs under {p}")
    fdir = next((os.path.join(p, x) for x in ("findings", "RESULT/findings") if os.path.isdir(os.path.join(p, x))), None)
    csvf = next((os.path.join(p, x) for x in ("findings.csv", "RESULT/findings.csv") if os.path.isfile(os.path.join(p, x))), None)
    fs = []
    if fdir and csvf:
        for r in csv.DictReader(open(csvf)):
            route = r.get("endpoint"); param = r.get("param")
            if route is None:                                  # Output-layout findings.csv: route+param in description text
                t = " ".join(v for v in (r.get("target", ""), r.get("input", "")) if v)
                mr = re.search(r"(/\S+)", t); route = mr.group(1).rstrip(",") if mr else ""
                mp = re.search(r"parameter\s+(\S+)", t); param = mp.group(1).rstrip(",") if mp else ""
            for n in ("poc.raw", "input.raw", "crash_input.raw"):
                f = os.path.join(fdir, next((x for x in os.listdir(fdir) if x.startswith(r["id"] + "_")), "?"), n)
                if os.path.isfile(f):
                    fs.append(dict(id=r["id"], route=route or "", param=param or "", cwe=r.get("cwe", ""), input=f)); break
    d["findings"] = fs
    d["name"] = re.sub(r"-output.*|-\d+core$", "", os.path.basename(p.rstrip("/")))
    for ri in ("metrics/run_info.txt", "RESULT/run_info.txt"):     # firmware=<path> names the image of that run
        if os.path.isfile(os.path.join(p, ri)):
            m = re.search(r"(?m)^firmware=(.*)$", open(os.path.join(p, ri)).read())
            if m: d["name"] = os.path.splitext(os.path.basename(m.group(1).strip()))[0]; break
    fw = re.search(r"V\d+\.\d+\.\d+\.\d+", d["name"]); d["name"] = fw.group(0) if fw else d["name"]
    return d

old, new = load_run(A.old), load_run(A.new)
if A.old_name: old["name"] = (re.search(r"V\d+\.\d+\.\d+\.\d+", A.old_name) or re.search(".*", A.old_name)).group(0)
rep = {}
for l in open(os.path.join(A.new, "work/replay.env") if os.path.isfile(os.path.join(A.new, "work/replay.env")) else os.devnull):
    k, _, v = l.rstrip("\n").partition("="); rep[k] = v
TARGET = rep.get("TARGET", "/bin/httpd"); LIBDL = rep.get("GUEST_LIBDL", "/lib/libdl.so.0")
TARGS = rep.get("TARGET_ARGS", ""); HENV = rep.get("HARNESS_ENV", "HARNESS_ORACLE_TAINT=1 HARNESS_GETVALUE_CAP=1499")
HOSTD = rep.get("HOST_DIRS", "").split()
for d in HOSTD:
    try: os.makedirs(d, exist_ok=True)
    except OSError: pass


# ---------- A: file diff
def md5s(root):
    m = {}
    for dp, dn, fn in os.walk(root):
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p): continue
            try: m[os.path.relpath(p, root)] = hashlib.md5(open(p, "rb").read()).hexdigest()
            except OSError: pass
    return m
mo, mn = md5s(old["rootfs"]), md5s(new["rootfs"])
rows = [(p, "changed") for p in sorted(mo.keys() & mn.keys()) if mo[p] != mn[p]] + \
       [(p, "added") for p in sorted(mn.keys() - mo.keys())] + [(p, "removed") for p in sorted(mo.keys() - mn.keys())]
with open(f"{A.out}/files_changed.csv", "w") as f:
    f.write("path,status\n"); [f.write(f"{p},{s}\n") for p, s in rows]
print(f"A files: {len(rows)} differ ({sum(1 for _, s in rows if s == 'changed')} changed)")


# ---------- B: httpd diff
def dynfuncs(binp):
    out = {}
    for l in sh("arm-linux-gnueabi-readelf", "-sW", "--dyn-syms", binp).splitlines():
        f = l.split()
        if len(f) >= 8 and f[3] == "FUNC" and f[6] != "UND":
            out[f[7].split("@")[0]] = (int(f[1], 16) & ~1, int(f[2]))
    return out

def fingerprint(binp, funcs):
    dis = sh("arm-linux-gnueabi-objdump", "-d", binp).splitlines()
    ins = []
    for l in dis:
        m = re.match(r"\s+([0-9a-f]+):\s+[0-9a-f]{4,8}\s+(.*)", l)
        if m: ins.append((int(m.group(1), 16), m.group(2)))
    addrs = [a for a, _ in ins]
    import bisect
    fp = {}
    for n, (a, sz) in funcs.items():
        i = bisect.bisect_left(addrs, a); j = bisect.bisect_left(addrs, a + sz)
        calls = collections.Counter(); cmps = []
        for _, t in ins[i:j]:
            m = re.search(r"\bbl?x?\w*\s+[0-9a-f]+ <([^>+]+)", t)
            if t.startswith("bl") and m: calls[m.group(1).replace("@plt", "")] += 1
            m = re.match(r"cmp\s+\w+, #(\d+)", t)
            if m: cmps.append(int(m.group(1)))
        fp[n] = dict(n=j - i, calls=calls, cmps=sorted(cmps))
    return fp

def routes(root, tag, first=None):
    """route table: websFormDefine address is tried as the given one first, else found as the most-called function that
    gives the most routes with a named handler"""
    binp = root + TARGET
    cnt = collections.Counter(m.group(1) for l in sh("arm-linux-gnueabi-objdump", "-d", binp).splitlines()
                              for m in [re.search(r"\tbl\s+([0-9a-f]+) <", l)] if m)
    cand = ([first] if first else []) + ["0x" + a for a, n in cnt.most_common(60) if n >= 100]
    best, bn_ = {}, -1
    for c in cand:
        out = os.path.join(A.work, f"routes_{tag}.tsv")
        subprocess.run(["python3", "-I", f"{A.code}/triage/root_cause/routes.py", binp, out],
                       env=dict(os.environ, ROUTES_DEFINE=c), capture_output=True, text=True)
        r = {}
        if os.path.isfile(out):
            for l in open(out):
                f = l.rstrip("\n").split("\t")
                if len(f) >= 2 and re.fullmatch(r"[A-Za-z]\w{2,}", f[0]) and re.fullmatch(r"[A-Za-z_]\w*", f[1]): r[f[0]] = f[1]
        if len(r) > bn_: best, bn_ = r, len(r)
        if len(r) > 100: break
    with open(os.path.join(A.work, f"routes_{tag}.tsv"), "w") as f:
        f.write("".join(f"{k}\t{v}\n" for k, v in best.items()))
    return best

bo, bn = old["rootfs"] + TARGET, new["rootfs"] + TARGET
fo, fn_ = dynfuncs(bo), dynfuncs(bn)
fpo, fpn = fingerprint(bo, fo), fingerprint(bn, fn_)
ro, rn = routes(old["rootfs"], "old", "0x1721c"), routes(new["rootfs"], "new", "0x1721c")
print(f"B functions old={len(fo)} new={len(fn_)}  routes old={len(ro)} new={len(rn)}")
h2r = collections.defaultdict(list)
for r, h in ro.items(): h2r[h].append(r)
DANGER = {"strcpy", "sprintf", "strcat", "sscanf", "doSystemCmd", "system", "popen", "gets", "vsprintf"}
SAFE = {"strncpy", "snprintf", "strlen", "strncat", "strnlen"}
cands = []; funcs_changed = 0
with open(f"{A.out}/funcs.csv", "w") as f:
    f.write("function,status\n")
    for n in sorted(fo.keys() | fn_.keys()):
        if n not in fn_: st = "removed"
        elif n not in fo: st = "added"
        else:
            a, b = fpo[n], fpn[n]
            st = "same" if (a["calls"] == b["calls"] and a["cmps"] == b["cmps"] and a["n"] == b["n"]) else "changed"
        f.write(f"{n},{st}\n")
        if st in ("changed", "removed"):
            funcs_changed += 1
            a = fpo[n]; b = fpn.get(n, dict(n=0, calls=collections.Counter(), cmps=[]))
            sc = 0; sig = []
            rts = h2r.get(n, [])
            if st == "removed" and any(r not in rn for r in rts): sc += 3; sig.append("route removed")
            for c in DANGER:
                if b["calls"][c] < a["calls"][c]: sc += 3; sig.append(f"-{c}")
            for c in SAFE:
                if b["calls"][c] > a["calls"][c]: sc += 2; sig.append(f"+{c}")
            if any(x >= 8 and x not in a["cmps"] for x in b["cmps"]): sc += 2; sig.append("+cmp")
            cands.append((sc, n, ",".join(rts[:3]), hex(fo[n][0]) if n in fo else "", hex(fn_[n][0]) if n in fn_ else "", ";".join(sig)))
cands.sort(key=lambda x: -x[0])
with open(f"{A.out}/candidates.csv", "w") as f:
    f.write("rank,function,route,old_addr,new_addr,signals,score\n")
    for i, (sc, n, rt, oa, na, sg) in enumerate(cands, 1): f.write(f"{i},{n},{rt},{oa},{na},{sg},{sc}\n")
with open(f"{A.out}/routes_diff.csv", "w") as f:
    f.write("route,old_handler,new_handler,status\n")
    for r in sorted(ro.keys() | rn.keys()):
        st = "removed" if r not in rn else "added" if r not in ro else "same" if ro[r] == rn[r] else "handler_changed"
        if st != "same": f.write(f"{r},{ro.get(r,'')},{rn.get(r,'')},{st}\n")
routes_removed = sum(1 for r in ro if r not in rn)
print(f"C candidates: {len(cands)}; top: " + ", ".join(f"{n}({sc})" for sc, n, *_ in cands[:5]))


# ---------- D: replay
def replay(root, inp, keep=False):
    c = ["timeout", str(RTO), "env"] + HENV.split() + ["qemu-arm-static", "-L", root, "-E",
         f"LD_PRELOAD={root}{LIBDL}:{A.code}/harness/web_harness/libharness.so:{A.code}/engine/gradient_feedback/libdispatch_grad.uclibc.so",
         root + TARGET] + TARGS.split()
    r = subprocess.run(c, stdin=open(inp, "rb"), capture_output=True)
    return r.returncode, r.stdout

def crashes(root, inp, n):
    k = 0
    for _ in range(n):
        if left() <= 0: return None
        k += replay(root, inp)[0] in (139, -11)
    return k

def route_alive(root, rtab, route):
    return route in rtab

verd = collections.Counter(); matrix = []
def judge(src, fnd, ro_, rn_, rtab_other, other_root, src_root):
    ctl = crashes(src_root, fnd["input"], 1)
    if ctl is None: return "NOT RUN (time)", "-", "-", "-"
    if ctl != 1: return "INCONCLUSIVE", 0, "-", "-"
    oth = crashes(other_root, fnd["input"], 3)
    if oth is None: return "NOT RUN (time)", 1, "-", "-"
    rk = fnd["route"].split("?")[0].rstrip("/").split("/")[-1]
    known = rk in ro or rk in rn                 # route parsed from at least one table (else: unknown, counted as alive)
    alive = fnd["route"] in rtab_other or not known or not fnd["route"].startswith("/goform")
    if src == "old":
        if oth >= 2: v = "STILL VULNERABLE"
        elif oth == 0: v = "FIXED" if alive else "FIXED (route removed)"
        else: v = "STILL VULNERABLE (flaky)"
        return v, 1, f"{oth}/3", ("yes" if alive else "no") if known else "?"
    if oth >= 2: v = "OLD RUN MISSED IT"
    elif oth == 0 and alive: v = "REGRESSION"
    else: v = "INCONCLUSIVE"
    return v, 1, f"{oth}/3", ("yes" if alive else "no") if known else "?"

def rtab_set(rt): return {r for r in rt}
def goform_key(r): return r.split("/")[-1]
rn_keys = {goform_key(r) for r in rn}; ro_keys = {goform_key(r) for r in ro}
class Keys(set):
    def __contains__(self, r): return goform_key(r) in self
for fnd in old["findings"]:
    v, c, o3, al = judge("old", fnd, ro, rn, Keys(rn_keys) if False else {x for x in rn} | {"/goform/" + k for k in rn_keys}, new["rootfs"], old["rootfs"])
    verd[v] += 1; matrix.append((fnd["id"], "old", fnd["route"], fnd["param"], fnd["cwe"], c, o3, al, v))
for fnd in new["findings"]:
    v, c, o3, al = judge("new", fnd, rn, ro, {x for x in ro} | {"/goform/" + k for k in ro_keys}, old["rootfs"], new["rootfs"])
    verd[v] += 1; matrix.append((fnd["id"], "new", fnd["route"], fnd["param"], fnd["cwe"], c, o3, al, v))
with open(f"{A.out}/version_matrix.csv", "w") as f:
    f.write("finding,from,route,param,cwe,control_crash,other_version_crashes,route_alive_other,verdict\n")
    for m in matrix: f.write(",".join(str(x) for x in m) + "\n")
for m in matrix: print("D", *m)

# findings of the new run get a line
for m in matrix:
    if m[1] == "new":
        for fd in glob.glob(f"{A.new}/findings/{m[0]}_*/finding.txt"):
            with open(fd, "a") as f: f.write(f"older version {old['name']}: {m[8]}\n")

S = (f"patchdiff old={old['name']} new={new['name']} files_changed={len(rows)} funcs_changed={funcs_changed} "
     f"routes_removed={routes_removed} fixed={verd['FIXED'] + verd['FIXED (route removed)']} "
     f"still={verd['STILL VULNERABLE'] + verd['STILL VULNERABLE (flaky)']} regression={verd['REGRESSION']} "
     f"old_missed={verd['OLD RUN MISSED IT']} inconclusive={verd['INCONCLUSIVE']} not_run={verd['NOT RUN (time)']}")
open(f"{A.out}/summary.txt", "w").write(S + "\n"); print(S)
with open(f"{A.out}/README.txt", "w") as f:
    f.write(S + "\n\nTop candidates (changed functions, ranked):\n")
    for i, (sc, n, rt, oa, na, sg) in enumerate(cands[:10], 1): f.write(f"  {i}. {n} route={rt or '-'} score={sc} {sg}\n")
    f.write("\nVerdicts per finding: version_matrix.csv\nFixed or route removed:\n")
    for m in matrix:
        if m[8].startswith("FIXED"): f.write(f"  {m[0]} {m[2]} param={m[3]} ({m[4]}): old crashes, new {m[6]} -> {m[8]}\n")
    f.write("\nFiles: files_changed.csv funcs.csv routes_diff.csv candidates.csv version_matrix.csv\n")
