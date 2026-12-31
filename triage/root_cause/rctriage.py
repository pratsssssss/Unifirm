#!/usr/bin/env python3
"""rctriage: root-cause-aware crash triage for the UNIFIRM pipeline (successor of harness/web_harness/triage_crashes.py,
which stays unchanged and is imported for its parsing and live-reproduction steps).

Design, implemented in order:
  1  composite root-cause key   candidate_key = (method, endpoint, param, payload_class)   [first grouping]
                                root_cause_key = (handler, sink call site, input source, CWE)
                                fallback       = (handler, sink function, CWE) if the call site is unknown
  2  crash context              every confirmed crash is replayed once more with ctx.so + model.so + the pact.so
                                plugin: fault pc/lr/sp/address, r0-r3, faulting instruction, module, sink
                                function (dynamic symbols / PLT), shadow call stack (cannot be smashed),
                                first write into a saved return address, config/auth state, endpoint, params
  3  CFG/path hash              executed blocks from the handler entry, sliced to the static handler-to-sink
                                subgraph (cfg.py, capstone), hashed; same key + similar path = one finding
  4  global registry            one registry across runs and configurations, keyed by the root-cause key
  5  differential analysis      crash vs. non-crash for the culprit parameter: length threshold or required
                                metacharacters, near-misses from the AFL queue, first diverging block
  6  feedback export            confirmed endpoints/parameters -> grammar overlay (min_sink_dist 0), near-miss
                                seeds, dictionary, run script that uses the existing env knobs (no code change)
  7  reports                    per finding: root-cause explanation + reachability evidence
  eval                          grouping schemes compared on the same crashes (RCABench framing) and on a CVE
                                ground-truth set (cveset.py)

Run inside unifirm with /work = the core tree (run.sh stage rctriage does this for every supported vendor):
    python3 triage/root_cause/rctriage.py LABEL=OUTDIR [LABEL=OUTDIR ...]      (LABEL names the configuration/run)
Env: RESULTS (default /core/results/rctriage), REGISTRY (default /core/results/registry.json), JOBS (12),
     CVESET=dir (extra labelled inputs, file names <truth>__<variant>.raw), SKIP_DIFF=1, SKIP_EVAL_SEGLOC=1
Target (run.sh sets these from target.env; defaults = AC15 in /core):
     ROOTFS, TARGET (server path in the rootfs), TARGET_ARGS, MODULES (app modules), CODE_LO, GRAMMAR, SINKS, DICT,
     SEEDS_DIR, ROUTES_TSV (route<TAB>handler; a route without a leading / gets ROUTE_PREFIX, default /goform/),
     MODEL_CFG (factory config key=value, "" = none), MODEL_API (cfm|nvram|none), PROBE_AUTH (auth header line),
     RCT_BUILD (ctx.so, model.so, pact.so)
"""
import collections
import concurrent.futures
import csv
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from multiprocessing import Pool

CORE = os.environ.get("CORE", "/core")
os.environ.setdefault("QEMU", "/usr/bin/qemu-arm-static")
os.environ.setdefault("SEGLOC", CORE + "/harness/web_harness/segloc.so")
sys.path.insert(0, CORE + "/harness/web_harness")
sys.path.insert(0, CORE + "/triage/root_cause")
import triage_crashes as base  # noqa: E402  (first-pass triage: parse_req, run, seg_pcs reused unchanged)
import reqedit as R  # noqa: E402
from cfg import Slicer  # noqa: E402

ROOTFS = base.ROOTFS
TARGET = os.environ.get("TARGET", "/bin/httpd")
HTTPD = ROOTFS + "/" + TARGET.lstrip("/")           # the server under test (GoAhead: /bin/httpd)
SERVER = os.path.basename(TARGET)                   # its module name in maps / sinks.json
TARGS = os.environ.get("TARGET_ARGS", "").split()
CODE_LO = int(os.environ.get("CODE_LO", "0x8000"), 16)
L2 = os.environ.get("L2", CORE + "/engine/static_analysis/out")
BLD = os.environ.get("RCT_BUILD", CORE + "/triage/root_cause/build")
PLUGIN = BLD + "/pact.so"
PRELOAD = ":".join([base.LIBDL, BLD + "/model.so", base.HARN, base.GRAD, BLD + "/ctx.so"])
# heap oracle replay: guard.so (guard-page heap) first, so its malloc/free replace libc's (HEAP_ORACLE=0 = off)
GUARD = BLD + "/guard.so"
GUARD_PRELOAD = ":".join([base.LIBDL, GUARD, BLD + "/model.so", base.HARN, base.GRAD, BLD + "/ctx.so"])
HEAP_ORACLE = os.environ.get("HEAP_ORACLE", "1") != "0" and os.path.isfile(GUARD)
GRAMMAR_PATH = os.environ.get("GRAMMAR", CORE + "/engine/static_analysis/out/grammar.json")
GRAMMAR = json.load(open(GRAMMAR_PATH))
SINKS = json.load(open(os.environ.get("SINKS", L2 + "/sinks.json")))
DICT_PATH = os.environ.get("DICT", L2 + "/dict.txt")
SEEDS_DIR = os.environ.get("SEEDS_DIR", CORE + "/engine/mutator/seeds")
_dcfg = ROOTFS + "/webroot_ro/default.cfg"
MODEL_CFG = os.environ.get("MODEL_CFG", _dcfg if os.path.exists(_dcfg) else "")
MODEL_API = os.environ.get("MODEL_API", "cfm")
ROUTE_PREFIX = os.environ.get("ROUTE_PREFIX", "/goform/")
PROBE_AUTH = os.environ.get("PROBE_AUTH", "Cookie: password=x")
PACT_ROOT = os.environ.get("PACT_ROOT", "/")         # plugin prints guest maps whose path contains this
PACT_LIMIT = os.environ.get("PACT_LIMIT", "300000000")  # instruction cap per context replay (loop/hang oracle)
OUT = os.environ.get("RESULTS", CORE + "/results/rctriage")
REGISTRY = os.environ.get("REGISTRY", CORE + "/results/registry.json")
JOBS = int(os.environ.get("JOBS", "12"))
APP = {os.path.basename(m) for m in os.environ.get("MODULES", "bin/httpd lib/libCfm.so lib/libcommon.so").split()}
TOOLS = {"ctx.so", "model.so", "guard.so"}                         # triage preloads: never part of a reported call chain
GETTERS = {"GetValue", "GetCfmValue", "GetUrlValue", "GetIniFileValue", "vos_get_value_from_file",
           "envram_get_value", "bcm_nvram_get"}
SHELL_META = ["`", ";", "|", "\n", "$(", "&&", "&", ">", "<"]
ORACLE_META = ["`", ";", "|", "\n", "$(", "&&"]          # what harness.c inj_check() looks for
HANDLER_AT = {int(v["handler_addr"], 16): v["handler"] for v in GRAMMAR.values() if v.get("handler_addr")}
EP_HANDLER = {v["url"]: (v["handler"], int(v["handler_addr"], 16)) for v in GRAMMAR.values()
              if v.get("handler_addr") and v.get("url")}
# routes registered in the binary (websFormDefine calls, triage/root_cause/routes.py): route -> handler
# harness switch for "no prior login" (fork-mode harness: HARNESS_NOPRIME); override per harness
NOAUTH_ENV = tuple(x for x in os.environ.get("NOAUTH_ENV", "HARNESS_NOPRIME=1").split(",") if x)
RUN_ID = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
URL_PROBE = {}
ROUTES_TSV = os.environ.get("ROUTES_TSV", CORE + "/triage/root_cause/routes.tsv")
ROUTES = dict(l.rstrip("\n").split("\t")[:2] for l in open(ROUTES_TSV) if "\t" in l) if os.path.exists(ROUTES_TSV) else {}


def route_url(r):
    return r if r.startswith("/") else ROUTE_PREFIX + r
H_ADDR = {v["handler"]: int(v["handler_addr"], 16) for v in GRAMMAR.values() if v.get("handler_addr")}


def _dyn_httpd():
    out = subprocess.run(["arm-linux-gnueabi-nm", "-D", "--defined-only", HTTPD], capture_output=True, text=True).stdout
    return {f[2]: int(f[0], 16) for f in (l.split() for l in out.splitlines()) if len(f) == 3 and f[1] in "TtWw"}


_DYN = _dyn_httpd()
for _r, _h in ROUTES.items():
    _a = int(_h[7:], 16) if _h.startswith("static:") else H_ADDR.get(_h, _DYN.get(_h))
    if _a:
        # a table entry without a symbol is named after its first route: "handler:hedwig.cgi"
        _hn = _h if not _h.startswith("static:") else HANDLER_AT.get(_a, "handler:" + _r)
        EP_HANDLER[route_url(_r)] = (_hn, _a)
        HANDLER_AT.setdefault(_a, _hn)
GRAMMAR_URL_WRONG = {v["handler"]: v["url"] for v in GRAMMAR.values() if v.get("kind") == "goform" and v.get("url")
                     and v["handler"] in set(ROUTES.values()) and v["url"].split("/")[-1] not in ROUTES}
CWE_NAME = {"CWE-78": "OS command injection", "CWE-121": "stack-based buffer overflow",
            "CWE-787": "out-of-bounds write", "CWE-125": "out-of-bounds read", "CWE-476": "NULL pointer dereference",
            "CWE-119": "memory access outside a valid buffer", "CWE-835": "infinite loop", "CWE-617": "reachable abort",
            "CWE-122": "heap-based buffer overflow", "CWE-416": "use after free", "CWE-415": "double free",
            "ORACLE-FP": "injection-oracle false positive (metacharacter from a firmware constant)",
            "UNCLASSIFIED": "crash not classified (evidence does not support a bug class)"}


def hx(s):
    return int(s, 16)


def crashed(rc):
    return 128 < rc < 160


# ------------------------------------------------------------------ context replay (plan item 2)
def ctx_run(data, frm=None, env=(), timeout=90, preload=None):
    pa = f"{PLUGIN},arg=root={PACT_ROOT},arg=limit={PACT_LIMIT}" + (f",arg=from={frm:#x}" if frm else "")
    cmd = ["/afl/afl-qemu-trace", "-L", ROOTFS, "-plugin", pa, "-E", "LD_PRELOAD=" + (preload or PRELOAD),
           "-E", "MODEL_CFG=" + MODEL_CFG, "-E", "MODEL_API=" + MODEL_API]
    for e in env:
        cmd += ["-E", e]
    t = time.time()
    try:
        p = subprocess.run(cmd + [HTTPD] + TARGS, input=data, capture_output=True, timeout=timeout, cwd="/tmp")
        rc, err = p.returncode, p.stderr.decode("latin-1")
    except subprocess.TimeoutExpired as e:
        rc, err = 124, (e.stderr or b"").decode("latin-1")
    rc = 128 - rc if rc < 0 else rc
    r = parse(err)
    r["rc"], r["secs"] = rc, round(time.time() - t, 2)
    return r


def unesc(s):
    return re.sub(r"\\(x[0-9a-f]{2}|n|r|\\)", lambda m: {"n": "\n", "r": "\r", "\\": "\\"}.get(
        m.group(1), chr(int(m.group(1)[1:], 16)) if m.group(1).startswith("x") else m.group(1)), s)


def parse(err):
    r = {"maps": [], "oobw": [], "ctx": None, "state": None, "faultstack": None, "path": None, "hang": None,
         "gv": [], "sv": [], "cmds": [], "masked": [], "capped": [], "refused": [], "heap": []}
    host = []
    for l in err.splitlines():
        if l.startswith("PACT MAP "):
            f = l.split()
            a, b = f[2].split("-")
            host.append((hx(a), hx(b), hx(f[4]), f[-1]))
    starts = [h for h in host if os.path.basename(h[3]) == SERVER and h[2] == 0]
    gb = (min(h[0] for h in starts) - CODE_LO) if starts else 0
    mods = {}
    for a, b, off, path in host:
        n = os.path.basename(path)
        m = mods.setdefault(n, [a - gb, b - gb, None, path])
        m[0], m[1] = min(m[0], a - gb), max(m[1], b - gb)
        if off == 0:
            m[2] = a - gb if m[2] is None else min(m[2], a - gb)
    r["maps"] = sorted((v[0], v[1], 0 if k == SERVER else (v[2] if v[2] is not None else v[0]), k, v[3])
                       for k, v in mods.items())
    seen_fault = False
    for l in err.splitlines():
        if l.startswith("TRI-CTX "):
            seen_fault = True
            r["ctx"] = {k: hx(v) for k, v in (x.split("=") for x in l.split()[1:])}
        elif l.startswith("TRI-STATE "):
            r["state"] = dict(x.split("=") for x in l.split()[1:])
        elif l.startswith("PACT STACK_OOBW") and not seen_fault:
            kv = dict(x.split("=") for x in l.split()[2:])
            r["oobw"].append({k: (int(v) if k == "frames_up" else hx(v)) for k, v in kv.items()})
            r["oobw"][-1]["_next"] = True
        elif l.startswith("PACT STACK ") and r["oobw"] and r["oobw"][-1].get("_next"):
            r["oobw"][-1]["stack"] = frames(l)
            del r["oobw"][-1]["_next"]
        elif l.startswith("PACT FAULTSTACK") and r["faultstack"] is None:
            r["faultstack"] = frames(l)
        elif l.startswith("PACT PATH") and r["path"] is None:
            r["path"] = [hx(x) for x in l.split()[3:]]
        elif l.startswith("PACT HANG"):
            r["hang"] = {k: (hx(v) if k == "loop_header" else int(v)) for k, v in (x.split("=") for x in l.split()[2:])}
        elif l.startswith("PACT STACK ") and r["hang"] and r.get("hangstack") is None:
            r["hangstack"] = frames(l)
        elif l.startswith("TRI-GV ") or l.startswith("TRI-SV "):
            f = l.split(" ", 3)
            if len(f) == 4 and f[2].isdigit():
                r["gv" if l[4] == "G" else "sv"].append((hx(f[1]), int(f[2]), unesc(f[3])))
        elif l.startswith("PACT-HEAP-STAT allocs="):
            r["heap_allocs"] = hx(l.split("=", 1)[1])
        elif l.startswith("PACT-HEAP kind="):
            kv = dict(x.split("=", 1) for x in l.split()[1:] if "=" in x)
            r["heap"].append({k: (v if k == "kind" else hx(v)) for k, v in kv.items()})
        elif l.startswith("TRI-CMD "):
            r["cmds"].append(unesc(l[8:]))
        elif l.startswith("TRI-MASK "):
            r["masked"].append(l[9:])
        elif l.startswith("TRI-CAP "):
            r["capped"].append(l[8:])
        elif l.startswith("TRI-REFUSE "):
            r["refused"].append(l[11:])
    return r


def frames(line):
    return [tuple(hx(x) for x in f.split(">")) for f in line.split()[3:]]


def modof(r, a):
    for lo, hi, b, name, _ in r["maps"]:
        if lo <= a < hi:
            return name, a - b
    return None, a


def rel(r, a):
    n, o = modof(r, a)
    return f"{n}+0x{o:x}" if n else f"abs:0x{a:08x}"


def is_app(r, a):
    return modof(r, a)[0] in APP


# ------------------------------------------------------------------ symbols
_SYMS = {}


def modpath(r, name):
    for *_, n, p in r["maps"]:
        if n == name:
            return p
    return None


def symtab(name, path):
    if name not in _SYMS:
        syms = {}
        if path and os.path.exists(path):
            for args in (["arm-linux-gnueabi-nm", "-D", "--defined-only", path],
                         ["arm-linux-gnueabi-nm", "--defined-only", path]):
                out = subprocess.run(args, capture_output=True, text=True).stdout
                for l in out.splitlines():
                    f = l.split()
                    if len(f) == 3 and f[1] in "TtWw":
                        syms[hx(f[0])] = f[2]
            out = subprocess.run(["arm-linux-gnueabi-objdump", "-d", "-j", ".plt", path], capture_output=True,
                                 text=True).stdout
            for a, n in re.findall(r"^([0-9a-f]+) <(\S+@plt)>:", out, re.M):
                syms[hx(a)] = n
            if name == SERVER:
                for a, n in HANDLER_AT.items():
                    syms[a] = n
                for s in SINKS:
                    if s.get("module") == SERVER and s.get("func_off"):
                        syms.setdefault(hx(s["func_off"]), s["func"])
        ks = sorted(syms)
        _SYMS[name] = (ks, [syms[k] for k in ks])
    return _SYMS[name]


def symbol(r, a, exact=False):
    """'GetValue@plt', 'formAdvGetLanIp+0x4e0', 'libc.so.0!strcpy+0x10', or module+offset"""
    n, off = modof(r, a)
    if not n:
        return f"abs:0x{a:08x}"
    import bisect
    ks, names = symtab(n, modpath(r, n))
    i = bisect.bisect_right(ks, off) - 1
    pre = "" if n == SERVER else n + "!"
    if i < 0 or (exact and ks[i] != off) or (off - ks[i] > 0x2000 and not names[i].endswith("@plt")):
        return f"{n}+0x{off:x}"
    return f"{pre}{names[i]}" + (f"+0x{off - ks[i]:x}" if off != ks[i] else "")


_INSN = {}


def insn_at(r, a):
    n, off = modof(r, a)
    p = modpath(r, n) if n else None
    if not p:
        return ""
    if (p, off) not in _INSN:
        out = subprocess.run(["arm-linux-gnueabi-objdump", "-d", f"--start-address={off}", f"--stop-address={off + 4}",
                              p], capture_output=True, text=True).stdout
        m = re.findall(r"^\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+(.+)$", out, re.M)
        _INSN[(p, off)] = re.sub(r"\s+", " ", m[0].split(";")[0]).strip() if m else ""
    return _INSN[(p, off)]


# ------------------------------------------------------------------ classification and root-cause key (items 1, 2)
def request_values(data):
    return [(name, v.decode("latin-1")) for _, _, name, _, v in R.params(data)]


def shell_structure(cmd, value):
    """does `value` add shell syntax (separator, substitution, redirection) outside quotes in `cmd`?"""
    i = cmd.find(value)
    if i < 0:
        return False, "value not in command"
    q, found = None, []
    for j, c in enumerate(cmd):
        if q == "'":
            if c == "'":
                q = None
            continue
        if c in "'\"" and q is None:
            q = c
            continue
        if c == '"' and q == '"':
            q = None
            continue
        if not (i <= j < i + len(value)):
            continue
        if (q is None and c in ";|&\n<>") or c == "`" or (c == "$" and cmd[j + 1:j + 2] == "("):
            found.append(c if c != "$" else "$(")
    return bool(found), ("adds unquoted shell syntax " + " ".join(sorted(set(found)))) if found else \
        "value stays inside quotes / adds no shell syntax"


def provenance(cmds, data):
    """CWE-78 provenance: the command that tripped the harness oracle, and the request value that put the
    metacharacter there (None if the metacharacter is in a firmware constant)"""
    hit = [c for c in cmds if any(m in c for m in ORACLE_META)]
    if not hit:
        return None
    cmd = hit[-1]
    best, cands = None, []
    for name, v in request_values(data):
        if len(v) < 1 or v not in cmd:
            continue
        metas = [m for m in SHELL_META if m in v and m in cmd]
        if metas:
            cands.append((name, v))
            if best is None or len(v) > len(best[1]):
                best = (name, v, metas)
    if not best:
        return {"cmd": cmd, "field": None, "metas_in_cmd": [m for m in ORACLE_META if m in cmd]}
    ok, note = shell_structure(cmd, best[1])
    # several parameters can carry the same text (the fuzzer copies values): all of them are candidates, the
    # culprit is then decided by intervention in triage_one (provenance_by_intervention)
    tied = sorted({n for n, v in cands if best[1] in v or v in best[1]})
    return {"cmd": cmd, "field": best[0], "value": best[1][:200], "metas": best[2], "structure_changed": ok,
            "structure_note": note, "candidates": tied}


def provenance_by_intervention(data, pv):
    """when several request parameters carry the injected text, the culprit is the one whose repair (metacharacters
    replaced) alone stops the command oracle; the others are not read by the handler"""
    out = []
    for n in pv.get("candidates", []):
        v = next((v for _, _, nn, _, v in R.params(data) if nn == n), b"")
        fixed = v
        for m in SHELL_META:
            fixed = fixed.replace(m.encode(), b"_")
        if not crashed(run_bytes(R.set_value(data, n, fixed), oracle=True)):
            out.append(n)
    return out


def chain_frames(r, st):
    """app frames of a shadow stack, innermost first: [(callsite, callee)]"""
    return [(cs, fn) for cs, fn in (st or []) if is_app(r, cs)]


def handler_of(r, st, ep):
    """handler entry: the endpoint's grammar handler if it is on the stack, else any known handler on it"""
    fns = [fn for _, fn in (st or [])]
    if ep in EP_HANDLER and EP_HANDLER[ep][1] in fns:
        return EP_HANDLER[ep]
    for fn in reversed(fns):          # outermost known handler
        if fn in HANDLER_AT:
            return HANDLER_AT[fn], fn
    app = chain_frames(r, st)
    return (("caller:" + rel(r, app[-1][0])) if app else "?"), None


def analyse(r, data, ep, family):
    """-> dict with handler, sink site/function, cwe, input source, chain (for slicing), fault info"""
    ctx = r["ctx"] or {}
    out = {"fault_pc": rel(r, ctx["pc"]) if ctx else None, "fault_sym": symbol(r, ctx["pc"]) if ctx else None,
           "fault_addr": f"0x{ctx['addr']:x}" if ctx else None, "sig": ctx.get("sig") if ctx else None,
           "regs": {k: f"0x{ctx[k]:x}" for k in ("r0", "r1", "r2", "r3", "lr", "sp")} if ctx else {},
           "insn": insn_at(r, ctx["pc"]) if ctx else "", "state": r["state"]}
    st = r["faultstack"]
    write = None
    if family == "B" and r["oobw"]:
        write = r["oobw"][0]
        st = write.get("stack") or st
    if r["hang"] and not ctx:
        st = r.get("hangstack") or st
    handler, hentry = handler_of(r, st, ep)
    if hentry is None and r["faultstack"] and st is not r["faultstack"]:
        handler, hentry = handler_of(r, r["faultstack"], ep)
    app = chain_frames(r, st)
    sink_site = sink_fn = None
    if write is not None and is_app(r, write["pc"]):
        sink_site, sink_fn = write["pc"], symbol(r, write["pc"])
    elif family == "B" and not write and ctx and is_app(r, ctx["pc"]):
        sink_site, sink_fn = ctx["pc"], symbol(r, ctx["pc"])
    elif app:
        sink_site, callee = app[0]
        sink_fn = symbol(r, callee)
    out.update(handler=handler, handler_entry=hentry, sink_site=sink_site,
               sink=rel(r, sink_site) if sink_site is not None else None, sink_fn=sink_fn,
               first_bad_write=rel(r, write["pc"]) if write else None,
               first_bad_write_sym=symbol(r, write["pc"]) if write else None,
               smashed_frame=symbol(r, min((w for w in r["oobw"] if w["pc"] == write["pc"]),
                                           key=lambda w: w["frames_up"])["owner"]) if write else None,
               stack=[f"{symbol(r, cs)} -> {symbol(r, fn)}" for cs, fn in (st or [])
                      if modof(r, cs)[0] not in TOOLS][:12])
    # CWE (rule-based, by oracle class)
    if family == "A":
        pv = provenance(r["cmds"], data)
        out["provenance"] = pv
        out["cwe"] = "CWE-78" if pv and pv.get("field") else "ORACLE-FP"
    elif r["hang"] and not ctx:
        out["cwe"] = "CWE-835"
    elif write:
        out["cwe"] = "CWE-121"
    elif ctx and ctx.get("sig") == 6:
        out["cwe"] = "CWE-617"
    elif ctx and ctx["addr"] < 0x1000:
        out["cwe"] = "CWE-476"
    elif ctx and modof(r, ctx["pc"])[0] is None:
        out["cwe"] = "CWE-121"      # pc outside every module: a smashed return address (symptom)
    else:
        i = out["insn"]
        out["cwe"] = "CWE-787" if i.startswith(("str", "stm", "push")) else "CWE-125" if i.startswith(
            ("ldr", "ldm", "pop")) else "CWE-119"
    # input source
    src = None
    base_fn = (sink_fn or "").split("@")[0].split("+")[0].split("!")[-1]
    if family == "A":
        pv = out.get("provenance") or {}
        src = "param:" + pv["field"] if pv.get("field") else "firmware-constant"
    elif base_fn in GETTERS and sink_site is not None:
        calls = [g for g in r["gv"] if g[0] == sink_site + 4]
        if calls:
            key = max(calls, key=lambda g: g[1])[2]
            names = {n for n, _ in request_values(data)}
            src = "cfg:" + key
            out["source_note"] = ("request parameter of the same name, copied into the config store by the harness"
                                  if key in names else "not a request parameter (config state)")
    out["input_source"] = src
    # call chain from the handler entry down to the sink site, for path slicing (httpd functions only)
    chain = []
    if hentry is not None and sink_site is not None and modof(r, sink_site)[0] == SERVER:
        full = [(cs, fn) for cs, fn in (st or [])]
        fns = [fn for _, fn in full]
        if hentry in fns:
            k = fns.index(hentry)
            inner = [cs for cs, _ in full[:k]]               # call sites inside the chain, innermost first
            seq_fns = [fn for _, fn in full[:k + 1]][::-1]   # handler first
            seq_sites = inner[::-1] + [sink_site]
            for fn, site in zip(seq_fns, seq_sites):
                if modof(r, fn)[0] == SERVER and modof(r, site)[0] == SERVER and fn < site:
                    chain.append((fn, site))
    out["chain"] = chain
    # how much the sink site can be trusted as the root-cause location
    if family == "A":
        out["sink_evidence"] = "oracle"
    elif write is not None:
        out["sink_evidence"] = "first-bad-write"
    elif base_fn in COPY_FNS and sink_site is not None:
        out["sink_evidence"] = "copy-fault"
    else:
        out["sink_evidence"] = "symptom"
    out["cwe_family"] = CWE_FAMILY.get(out["cwe"], out["cwe"])
    return out


COPY_FNS = {"strcpy", "strncpy", "strcat", "strncat", "sprintf", "vsprintf", "snprintf", "vsnprintf", "memcpy",
            "memmove", "sscanf", "vos_strcpy", "gets", "fgets", "read", "recv"} | GETTERS
CWE_FAMILY = {"CWE-121": "OOB-WRITE", "CWE-787": "OOB-WRITE", "CWE-125": "BAD-READ", "CWE-119": "BAD-READ",
              "CWE-476": "NULL-DEREF", "CWE-78": "CMD-INJECTION", "ORACLE-FP": "ORACLE-FP", "CWE-835": "HANG",
              "CWE-617": "ABORT", "CWE-122": "OOB-WRITE", "CWE-416": "UAF", "CWE-415": "DOUBLE-FREE"}
# labels a heap-oracle result may replace: symptom-based ones only (evidence-based 121/476/617/835/78 stay)
HEAP_REPLACEABLE = {"CWE-787", "CWE-125", "CWE-119", "UNCLASSIFIED"}


def heap_check(data, frm, env):
    """Replay once with the guard-page heap. A class is assigned only from what guard.so saw happen:
    DOUBLE_FREE -> CWE-415, access to a freed block -> CWE-416, store past a block (or canary broken at free)
    -> CWE-122, load past a block -> CWE-125. No class when there is no heap event, when the fault is in a
    triage/harness library, when the faulting instruction is neither a load nor a store, or when the SAME heap
    event (kind, allocation site, fault pc) also happens with every request parameter removed (not input-caused;
    on AC15 httpd's fixed 255-byte memcpy reads past a 60 KB buffer on every request)."""
    g = ctx_run(data, frm, env=env, preload=GUARD_PRELOAD)
    if not g["heap"]:
        return {"kind": None, "allocs": g.get("heap_allocs"), "rc": g["rc"], "cwe": None}
    e = g["heap"][0]
    kind = e["kind"]
    pc = (g["ctx"] or {}).get("pc")
    info = {"kind": kind, "allocs": g.get("heap_allocs"), "obj_size": e.get("size"), "offset": e.get("off"), "rc": g["rc"],
            "alloc_site": rel(g, e["alloc_site"]) if e.get("alloc_site") else None,
            "alloc_sym": symbol(g, e["alloc_site"]) if e.get("alloc_site") else None,
            "free_site": rel(g, e["free_site"]) if e.get("free_site") else None,
            "fault_pc": rel(g, pc) if pc is not None else None, "fault_sym": symbol(g, pc) if pc is not None else None}
    x = data
    for i in reversed(range(len(R.params(x)))):
        x = R.drop_param(x, i)
    c = ctx_run(x, frm, env=env, preload=GUARD_PRELOAD)
    cpc = (c["ctx"] or {}).get("pc")
    if any(h["kind"] == kind and h.get("alloc_site") is not None and e.get("alloc_site") is not None
           and rel(c, h["alloc_site"]) == rel(g, e["alloc_site"]) for h in c["heap"]) and \
            cpc is not None and pc is not None and rel(c, cpc) == rel(g, pc):
        info.update(ignored="same heap event with every request parameter removed: not caused by the input", cwe=None)
        return info
    harness = {os.path.basename(base.HARN), os.path.basename(base.GRAD)} | TOOLS
    if kind in ("OOB", "UAF") and (pc is None or modof(g, pc)[0] in harness or modof(g, pc)[0] is None):
        info.update(ignored="fault pc not in the target's code", cwe=None)
        return info
    cwe = None
    if kind == "DOUBLE_FREE":
        cwe = "CWE-415"
    elif kind == "UAF":
        cwe = "CWE-416"
    elif kind == "OOB_SLACK":
        cwe = "CWE-122"
    elif kind == "OOB":
        i = insn_at(g, pc)
        info["insn"] = i
        cwe = "CWE-122" if i.startswith(("str", "stm", "push")) else "CWE-125" if i.startswith(("ldr", "ldm", "pop")) else None
    info["cwe"] = cwe
    return info


def rc_key(a):
    """plan item 1: (handler, sink call site, input source, CWE family); when the crash site is only a symptom
    (no first bad write, no oracle, not inside a copy routine) the plan's fallback without the call site is used"""
    h, src, fam = a["handler"], a.get("input_source") or "source?", a.get("cwe_family") or a["cwe"]
    if a.get("sink") and a.get("sink_evidence") != "symptom":
        return f"{h} | {a['sink']} | {src} | {fam}"
    return f"{h} | symptom | {src} | {fam}"


# ------------------------------------------------------------------ per-crash worker
_BENIGN = None


def benign():
    """realistic value per parameter name: factory default.cfg, then the default seeds (short values)"""
    global _BENIGN
    if _BENIGN is None:
        _BENIGN = {}
        for l in (open(MODEL_CFG, "rb") if MODEL_CFG and os.path.exists(MODEL_CFG) else []):
            k, eq, v = l.strip().partition(b"=")
            if eq and k and not k.startswith(b"#") and len(v) < 64:
                _BENIGN.setdefault(k.decode("latin-1"), v)
        for f in glob.glob(SEEDS_DIR + "/*"):
            for _, _, n, _, v in R.params(open(f, "rb").read()):
                if len(v) < 64 and not any(m.encode() in v for m in SHELL_META):
                    _BENIGN.setdefault(n, v)
    return _BENIGN


def site_of(data, ep, family):
    """(sink, CWE family) of a replay, None if it does not crash"""
    frm = EP_HANDLER.get(ep, (None, None))[1]
    r = ctx_run(data, frm, env=() if family == "A" else ("HARNESS_NO_CMD_ORACLE=1",))
    if not (crashed(r["rc"]) or r["rc"] == 124):
        return None
    a = analyse(r, data, ep, family)
    return a.get("sink") if a.get("sink_evidence") != "symptom" else "symptom:" + str(a.get("fault_pc")), \
        a["cwe_family"]


def culprits_by_intervention(data, ep, family, want):
    """input source by intervention (field repair): parameters whose repair to a realistic value alone makes THIS
    crash (same sink and CWE family) go away; another crash elsewhere does not count. If none: the input-causality
    check, does the request still produce this crash with no parameters at all?"""
    out = []
    ps = R.params(data)
    names = []
    for _, _, n, _, v in sorted(ps, key=lambda x: -len(x[4])):
        if n not in names:
            names.append(n)
    for n in names[:12]:
        good = benign().get(n, b"1")
        cur = next(v for _, _, nn, _, v in ps if nn == n)
        if cur == good:
            continue
        if site_of(R.set_value(data, n, good), ep, family) != want:
            out.append(n)
    if out:
        return "param:" + ",".join(out)
    empty = data
    for i in reversed(range(len(ps))):
        empty = R.drop_param(empty, i)
    if site_of(empty, ep, family) == want:
        return "none (same crash with all parameters removed: not input-caused)"
    return "unresolved (no single parameter repair removes the crash)"


def run_bytes(data, oracle=True):
    fd, p = tempfile.mkstemp(prefix="rct_", dir="/tmp")
    os.write(fd, data)
    os.close(fd)
    try:
        rc, _ = base.run(p, oracle=oracle)
    finally:
        os.unlink(p)
    return rc


def crashing_request(data, family):
    """index of the request that crashes: replay request 1, then 1-2, then 1-3, ... in a fresh process; the first
    prefix that crashes ends with the crashing request (later requests never run once the process has crashed).
    General: needs no route table. Returns None for single-request files or if no prefix crashes."""
    reqs = R.split(data)
    if len(reqs) < 2:
        return None
    for i in range(len(reqs)):
        rc = run_bytes(R.join(reqs[:i + 1]), oracle=(family == "A"))
        if crashed(rc) or rc == 124:
            return i
    return None


def probe_handler(url, entry, method="GET"):
    """does a plain request to `url` make the server run the code at `entry`? (PACT PATH from the entry is non-empty)
    Uses the harness's own login priming, so an auth-gated route still counts as reached."""
    req = f"{method} {url} HTTP/1.1\r\nHost: 192.168.0.1\r\n{PROBE_AUTH}\r\nConnection: close\r\n\r\n".encode()
    r = ctx_run(req, entry, env=("HARNESS_NO_CMD_ORACLE=1",), timeout=30)
    return bool(r["path"])


def run_layout(path, oracle, pad):
    """base.run with the environment grown by `pad` bytes. qemu-user hands the process environment to the guest,
    at the top of its stack, so the size shifts every stack address: an overflow can crash under one layout and
    hang or pass under another. Two runs with different sizes expose that; two identical runs cannot."""
    old = os.environ.get("TRI_LAYOUT_PAD")
    os.environ["TRI_LAYOUT_PAD"] = "a" * pad
    try:
        return base.run(path, oracle=oracle)
    finally:
        if old is None:
            os.environ.pop("TRI_LAYOUT_PAD", None)
        else:
            os.environ["TRI_LAYOUT_PAD"] = old


LAYOUT_PADS = (0, 32)


def triage_one(it):
    path = it["file"]
    data = open(path, "rb").read()
    info = base.parse_req(path) or ("?", "?", None, None)
    method, ep, param, cls = info
    t0 = time.time()
    rc1, _ = run_layout(path, True, LAYOUT_PADS[0])
    rc2, _ = run_layout(path, True, LAYOUT_PADS[1])        # same input, different stack layout
    # oracle off in a layout where the oracle-on run crashed, so on/off differ only in the oracle
    rc_off, _ = run_layout(path, False, LAYOUT_PADS[0] if crashed(rc1) or not crashed(rc2) else LAYOUT_PADS[1])
    if crashed(rc1) and crashed(rc2):
        repro = "yes"
    elif crashed(rc1) or crashed(rc2):
        repro = "flaky"         # crashes under one of the two stack layouts only (or other nondeterminism)
    elif rc1 == 124 and rc2 == 124:
        repro = "hang"
    else:
        repro = "no-crash"
    family = "B" if crashed(rc_off) else "A" if repro in ("yes", "flaky") else "H" if repro == "hang" else "-"
    o = dict(it, method=method, endpoint=ep, param=param, payload_class=cls, bytes=len(data),
             sha1=hashlib.sha1(data).hexdigest()[:12], rc=[rc1, rc2], rc_oracle_off=rc_off, repro=repro,
             layout_pads=list(LAYOUT_PADS),
             family=family, candidate_key=f"{method} {ep} {param} {cls}")
    if repro in ("yes", "flaky", "hang"):
        env = () if family == "A" else ("HARNESS_NO_CMD_ORACLE=1",)
        # S1 reads only the first request of the file; the fuzzer often packs several. Find the request that
        # really crashes by prefix replay, and use its endpoint.
        ci = crashing_request(data, family)
        if ci is not None:
            o["crashing_request"] = ci
            eps = R.endpoints(data)
            e2 = eps[ci] if ci < len(eps) else ep
            if e2 != ep:
                o["endpoint_s1"], ep = ep, e2
                o["endpoint"] = ep
        frm = EP_HANDLER.get(ep, (None, None))[1]
        r = ctx_run(data, frm, env=env)
        a = analyse(r, data, ep, family)
        # record the path from the entry of the handler that actually ran (shadow stack), whatever the static
        # tables say about this URL
        if a.get("handler_entry") is not None and a["handler_entry"] != frm:
            r = ctx_run(data, a["handler_entry"], env=env)
            a = analyse(r, data, ep, family)
        pv = a.get("provenance") or {}
        if family == "A" and not pv.get("cmd"):
            # the oracle-on run crashed and the oracle-off run did not, but the replay saw no shell command at all
            # (e.g. it crashes in one stack layout and hangs in another): nothing shows an injection
            a["input_source"] = "unresolved (no command with a shell metacharacter was observed in the replay)"
            a["cwe"], a["cwe_family"] = "UNCLASSIFIED", "UNCLASSIFIED"
        elif family == "A" and a.get("input_source") == "firmware-constant":
            # test the claim: with every request parameter removed the oracle must still fire
            x = data
            for i in reversed(range(len(R.params(x)))):
                x = R.drop_param(x, i)
            if crashed(run_bytes(x, oracle=True)):
                a["source_note"] = "tested: the oracle still fires with every request parameter removed"
            else:
                a["input_source"] = ("unresolved (the oracle stops when the request parameters are removed, but no "
                                     "parameter value appears in the command)")
                a["cwe"], a["cwe_family"] = "CWE-78", "CMD-INJECTION"
        if family == "A" and len(pv.get("candidates", [])) > 1:
            cul = provenance_by_intervention(data, pv)
            if len(cul) == 1:
                pv["field_by_intervention"], pv["field"] = cul[0], cul[0]
                a["input_source"] = "param:" + cul[0]
        if family == "B" and not a["input_source"]:
            want = (a.get("sink") if a.get("sink_evidence") != "symptom" else "symptom:" + str(a.get("fault_pc")),
                    a["cwe_family"])
            a["input_source"] = culprits_by_intervention(data, ep, family, want)
        # heap oracle after the input source (that step compares against plain, non-guard replays)
        if family == "B" and HEAP_ORACLE and (a["cwe"] in HEAP_REPLACEABLE or
                                              (a["cwe"] == "CWE-121" and a.get("first_bad_write") is None)):
            h = heap_check(data, frm if a.get("handler_entry") is None else a["handler_entry"], env)
            a["heap"] = h
            if h.get("cwe") and not h.get("ignored"):
                a["cwe_before_heap"], a["cwe"] = a["cwe"], h["cwe"]
                a["cwe_family"] = CWE_FAMILY.get(h["cwe"], h["cwe"])
        a["path"] = r["path"]
        a["ctx_rc"] = r["rc"]
        o.update(a)
        o["key"] = rc_key(a)
        if os.environ.get("SKIP_EVAL_SEGLOC") != "1" and family == "B":
            o["segloc_pc"], o["segloc_caller"] = base.seg_pcs(path)
    o["secs"] = round(time.time() - t0, 2)
    return o


# ------------------------------------------------------------------ path slicing + merge (item 3)
_SLICER = None


def slicer():
    global _SLICER
    if _SLICER is None:
        _SLICER = Slicer(HTTPD, list(HANDLER_AT))
    return _SLICER


def path_sig(o):
    if not o.get("path") or not o.get("chain"):
        return ()
    return slicer().sliced_path([tuple(x) for x in o["chain"]], o["path"])


def jaccard(a, b):
    """similarity of two sliced paths; an unrecorded path (empty) is no evidence either way"""
    a, b = set(a), set(b)
    if not a or not b:
        return 1.0
    return len(a & b) / len(a | b)


def merge_by_path(group, thr):
    """single-link components of crashes with the same root-cause key whose sliced paths are similar"""
    comps = []
    late = [o for o in group if o.get("symptom_of")]      # their path ends at a later crash site: not comparable
    for o in [o for o in group if not o.get("symptom_of")]:
        hit = [c for c in comps if any(jaccard(o["path_sig"], x["path_sig"]) >= thr for x in c)]
        merged = [o]
        for c in hit:
            merged += c
            comps.remove(c)
        comps.append(merged)
    if not comps:
        return [late] if late else []
    max(comps, key=len).extend(late)
    return comps


# ------------------------------------------------------------------ minimal input + differential (items 5, 7)
def same_key(data, ep, family, want, extra_env=()):
    frm = EP_HANDLER.get(ep, (None, None))[1]
    r = ctx_run(data, frm, env=(() if family == "A" else ("HARNESS_NO_CMD_ORACLE=1",)) + tuple(extra_env))
    if not (crashed(r["rc"]) or r["rc"] == 124):
        return False, r
    a = analyse(r, data, ep, family)
    src = want.split(" | ")[2] if want.count(" | ") == 3 else None
    if family == "B" and not a["input_source"]:
        a["input_source"] = src
    if family == "A" and src and src.startswith("param:") and \
            src[6:] in ((a.get("provenance") or {}).get("candidates") or []):
        a["input_source"] = src                       # culprit already decided by intervention
    return rc_key(a) == want, r


def culprit_param(f):
    src = f.get("input_source") or ""
    if src.startswith("param:"):
        return src[6:].split(",")[0]
    if src.startswith("cfg:"):
        return src[4:].split(" ")[0]
    return None


def minimise(rep):
    """minimal input selection: drop whole requests, then parameters, keeping the same root-cause key"""
    data, ep, fam, want = open(rep["file"], "rb").read(), rep["endpoint"], rep["family"], rep["key"]
    calls = 0
    keep = R.params(data)
    p = culprit_param(rep)
    for i in reversed(range(len(R.split(data)))):
        d2 = R.drop_request(data, i)
        if d2 != data:
            calls += 1
            if ep in R.endpoints(d2) and same_key(d2, ep, fam, want)[0]:
                data = d2
    i = 0
    while i < len(R.params(data)):
        ps = R.params(data)
        if ps[i][2] == p:
            i += 1
            continue
        d2 = R.drop_param(data, i)
        calls += 1
        if same_key(d2, ep, fam, want)[0]:
            data = d2
        else:
            i += 1
    del keep
    return data, calls


def differential(rep, data, queue_files):
    """AURORA-lite: what separates crashing from non-crashing inputs for the culprit parameter"""
    p, ep, fam, want = culprit_param(rep), rep["endpoint"], rep["family"], rep["key"]
    res = {"param": p}
    ps = [x for x in R.params(data) if x[2] == p]
    if not p or not ps:
        res["note"] = "culprit parameter not present in the minimal input"
        return res, data
    v = ps[0][4]
    calls = 0
    # near-misses: AFL queue entries (never crashed) of the same endpoint carrying the same parameter
    lens = []
    for q in queue_files.get(ep, []):
        for _, _, n, _, qv in R.params(open(q, "rb").read()):
            if n == p:
                lens.append(len(qv))
    res["queue_non_crashing"] = {"inputs": len(lens), "max_len": max(lens) if lens else None}
    if fam == "A":
        need = []
        for m in [m for m in SHELL_META if m.encode() in v]:
            d2 = R.set_value(data, p, v.replace(m.encode(), b"_"))
            calls += 1
            if not crashed(run_bytes(d2, oracle=True)):
                need.append(m)
        res["trigger"] = f"value of {p} contains " + (" or ".join(repr(m) for m in need) if need else
                                                      repr([m for m in SHELL_META if m.encode() in v]))
        res["required_metachars"] = need
        res["oracle_calls"] = calls
        return res, data
    # length threshold by bisection on a prefix of the value
    lo, hi = 0, len(v)
    if not crashed(run_bytes(R.set_value(data, p, v[:hi]))):
        res["note"] = "minimal input does not crash in a plain run"
        return res, data
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        calls += 1
        if crashed(run_bytes(R.set_value(data, p, v[:mid]))):
            hi = mid
        else:
            lo = mid
    d_hi, d_lo = R.set_value(data, p, v[:hi]), R.set_value(data, p, v[:lo])
    ok, r_hi = same_key(d_hi, ep, fam, want)
    frm = EP_HANDLER.get(ep, (None, None))[1]
    r_lo = ctx_run(d_lo, frm, env=("HARNESS_NO_CMD_ORACLE=1",))
    calls += 2
    res.update(threshold=hi, last_clean_len=lo, threshold_same_root_cause=ok,
               trigger=f"len({p}) >= {hi} crashes, len {lo} does not")
    if r_hi.get("path") and r_lo.get("path"):
        clean = set(r_lo["path"])
        div = [b for b in r_hi["path"] if b not in clean]
        res["first_divergent_block"] = symbol(r_hi, div[0]) if div else None
        res["divergent_blocks"] = len(div)
    if r_hi["gv"]:
        g = [x for x in r_hi["gv"] if x[2] == p]
        if g:
            res["getvalue_len_at_threshold"] = g[-1][1]
    # the crash threshold is not the overflow threshold: a stack overflow can be silent (nothing uses the smashed
    # slot before the process ends). With first-bad-write evidence, also bisect the shortest value whose write
    # already crosses a saved return address from the same sink call site.
    if rep.get("sink_evidence") == "first-bad-write" and rep.get("sink"):
        def oob(n):
            rr = ctx_run(R.set_value(data, p, v[:n]), frm, env=("HARNESS_NO_CMD_ORACLE=1",))
            return any(rel(rr, cs) == rep["sink"] for w in rr["oobw"] for cs, _ in (w.get("stack") or []))
        a_lo, a_hi = 0, hi
        if oob(a_hi):
            while a_lo + 1 < a_hi:
                mid = (a_lo + a_hi) // 2
                calls += 1
                if oob(mid):
                    a_hi = mid
                else:
                    a_lo = mid
            res["overflow_threshold"] = a_hi
            res["silent_overflow"] = a_hi < hi
            if a_hi < hi:
                res["trigger"] += (f"; the write already crosses a saved return address at len {a_hi} "
                                   f"(silent overflow from {a_hi} to {hi - 1})")
    res["oracle_calls"] = calls
    return res, (d_hi if ok else data)


def reachability(f, data, raw=None):
    """reachability evidence for one finding (item 7)"""
    ep, fam = f["endpoint"], f["family"]
    ev = {}
    r_name = ep.split("/")[-1]
    h = f.get("handler")
    if h and not h.startswith(("caller:", "?")):
        ev["route"] = (f"{ep}: the server's own request dispatch ran {h} for this request (handler frame on the "
                       "shadow call stack of the replay)")
        ev["route_registered"] = True
    else:
        where = next((x.split(" -> ")[0] for x in (f.get("stack") or []) if not x.startswith("libc")), "?")
        ev["route"] = (f"{ep}: no known request handler on the call stack; the crash is in {where}, i.e. in code "
                       "that runs before or outside handler dispatch (not decided whether the route matters)")
        ev["route_registered"] = None
    # Pre-auth test = a client that never logged in: every Cookie header removed AND no login primed in the process
    # (the harness otherwise logs in first, and the server may then accept later requests without a cookie, e.g.
    # by client address). Pre-auth only if the same root-cause key still results. Never assumed without this run.
    nc = R.strip_cookie(data)
    ok = same_key(nc, ep, fam, f["key"], extra_env=NOAUTH_ENV)[0]
    ev["auth"] = ("same root cause with no login at all (cookies removed, no login primed): pre-auth" if ok else
                  "with no login at all (cookies removed, no login primed) the root cause does not recur: needs a session")
    ev["pre_auth_rehost"] = ok
    # Realistic config model (MODEL_REAL=1): like the pre-auth test, it counts only if the SAME root-cause key results
    # (handler, sink call site, input source, CWE family); a crash somewhere else under the model does not confirm
    # this finding. same_key adds HARNESS_NO_CMD_ORACLE=1 itself for family B.
    renv = ("MODEL_REAL=1",)
    real_ok, rr = same_key(data, ep, fam, f["key"], extra_env=renv)
    ev["realistic_poc"] = "min" if real_ok else None
    # the minimiser may drop a setter request that really stores the long value (setter -> getter chain);
    # the full fuzzer input keeps it, so test that too
    if not real_ok and raw is not None and raw != data:
        ok2, r2 = same_key(raw, ep, fam, f["key"], extra_env=renv)
        if ok2:
            real_ok, rr, ev["realistic_poc"] = True, r2, "raw"
    other = (" (it still crashes, but not with this root cause)" if not real_ok and
             (crashed(rr["rc"]) or rr["rc"] == 124) else "")
    if MODEL_API == "cfm":
        ev["realistic_config_model"] = (
            "same root cause when request parameters no longer reach GetValue and values are cut to 1499 B " + ("(full fuzzer input: an earlier setter request stores the value) " if ev["realistic_poc"] == "raw" else "") +
            "(real libCfm behaviour)" if real_ok else
            "the same root cause does NOT result under the realistic config model" + other + ": the crash needs the "
            f"harness to copy a request parameter into the config store (masked keys: {', '.join(rr['masked'][:6])}); "
            "on the router the value must first be stored by a setter (<= 1499 B)")
    elif MODEL_API == "nvram":
        ev["realistic_config_model"] = (
            "same root cause when request parameters no longer reach nvram reads (factory nvram defaults instead) " +
            ("(full fuzzer input: an earlier request stores the value) " if ev["realistic_poc"] == "raw" else "")
            if real_ok else
            "the same root cause does NOT result under the realistic nvram model" + other + ": the crash needs the "
            f"harness to copy a request parameter into nvram (masked keys: {', '.join(rr['masked'][:6])}); on the "
            "router the value must first be stored by a setter")
    else:
        ev["realistic_config_model"] = (
            "no config store model for this image (MODEL_API=none): the replay without harness config copies "
            + ("gives the same root cause" if real_ok else "does NOT give the same root cause" + other))
    ev["realistic_crash"] = real_ok        # name kept for registry/feedback readers: now means "same root cause"
    site = f.get("sink") or ""
    m = re.match(re.escape(SERVER) + r"\+0x([0-9a-f]+)$", site)
    hits = [s for s in SINKS if m and s.get("module") == SERVER and s.get("callsite_off")
            and hx(s["callsite_off"]) == hx(m.group(1))]
    ev["static_sink_map"] = (f"layer-2 sinks.json lists this call site: {hits[0]['sink']} in {hits[0]['func']}, "
                             f"distance {hits[0]['distance']} from {hits[0]['nearest_handler']}") if hits else \
        "call site not in layer-2 sinks.json" + (" (GetValue copies are not modelled as sinks there)"
                                                 if "GetValue" in (f.get("sink_fn") or "") else "")
    ev["call_chain"] = f.get("stack", [])
    return ev


# ------------------------------------------------------------------ corpus, registry, feedback, eval
def corpus(specs):
    items, queues = [], collections.defaultdict(list)
    for spec in specs:
        label, _, d = spec.partition("=")
        for inst in sorted(glob.glob(d + "/*/")):
            st = {}
            sf = inst + "fuzzer_stats"
            if os.path.exists(sf):
                st = dict((l.split(":", 1)[0].strip(), l.split(":", 1)[1].strip()) for l in open(sf) if ":" in l)
            for f in sorted(glob.glob(inst + "crashes/id:*")):
                m = re.search(r"time:(\d+)", f)
                t_abs = int(st.get("start_time", 0)) + (int(m.group(1)) // 1000 if m else 0) if st else None
                items.append({"file": f, "config": label, "trial": f"{label}/{os.path.basename(inst.rstrip('/'))}",
                              "found_at": t_abs, "found_after_s": int(m.group(1)) // 1000 if m else None})
            for q in sorted(glob.glob(inst + "queue/id:*")):
                queues[R.endpoint(open(q, "rb").read(600))].append(q)
    cv = os.environ.get("CVESET")
    if cv:
        lab = json.load(open(cv + "/labels.json")) if os.path.exists(cv + "/labels.json") else {}
        for f in sorted(glob.glob(cv + "/*.raw")):
            b = os.path.basename(f)
            e = lab.get(b, {"entry": b.split("__")[0], "root": b.split("__")[0]})
            items.append({"file": f, "config": "cveset", "trial": "cveset", "found_at": None, "found_after_s": None,
                          "truth": e["entry"], "truth_root": e["root"]})
    for i, it in enumerate(items):
        it["id"] = i
    return items, queues


def update_registry(findings):
    import fcntl                                   # one registry for every run: parallel runs take turns
    os.makedirs(os.path.dirname(REGISTRY), exist_ok=True)
    with open(REGISTRY + ".lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        return _update_registry(findings)


def _update_registry(findings):
    reg = json.load(open(REGISTRY)) if os.path.exists(REGISTRY) else {}
    for f in findings:
        e = reg.setdefault(f["key"], {"first_seen": None, "configs": [], "trials": [], "inputs": 0})
        fs = [t for t in f["found_at"] if t]
        if fs and (e["first_seen"] is None or min(fs) < e["first_seen"]):
            e["first_seen"] = min(fs)
            e["first_seen_utc"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(min(fs)))
        e["configs"] = sorted(set(e["configs"]) | set(f["configs"]))
        e["trials"] = sorted(set(e["trials"]) | set(f["trials"]))
        e["n_trials"] = len(e["trials"])
        e["inputs"] = max(e["inputs"], f["members"])
        # stable id, owned by the registry (finding ids Fnnn are renumbered every run and their folders deleted)
        if not e.get("id"):
            e["id"] = "R%04d" % (1 + max([int(v["id"][1:]) for v in reg.values() if v.get("id")] or [0]))
        f["registry_id"] = e["id"]
        # the registry keeps its own copy of the smallest PoC; a path into findings/ would point at another bug
        # after the next run
        pdir = os.path.join(os.path.dirname(REGISTRY), "registry_pocs")
        os.makedirs(pdir, exist_ok=True)
        dst = os.path.join(pdir, e["id"] + ".raw")
        if not e.get("poc_bytes") or f["poc_bytes_min"] < e["poc_bytes"] or not os.path.exists(dst):
            shutil.copy(f["dir"] + "/poc_min.raw", dst)
            e.update(poc=dst, poc_bytes=f["poc_bytes_min"])
        e.pop("finding", None)
        runs = e.setdefault("findings_by_run", {})
        runs.setdefault(RUN_ID, [])
        if f["id"] not in runs[RUN_ID]:
            runs[RUN_ID].append(f["id"])
        e.update(repro=f["repro"], cwe=f["cwe"], handler=f["handler"], sink=f.get("sink"), sink_fn=f.get("sink_fn"),
                 input_source=f.get("input_source"), pre_auth_rehost=f["reach"].get("pre_auth_rehost"),
                 realistic_crash=f["reach"].get("realistic_crash"), last_run=RUN_ID)
    os.makedirs(os.path.dirname(REGISTRY), exist_ok=True)
    json.dump(reg, open(REGISTRY, "w"), indent=1, sort_keys=True)
    return reg


def export_feedback(findings):
    """item 6: confirmed endpoints/parameters back into the fuzzer through its existing env knobs"""
    d = OUT + "/feedback"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d + "/seeds")
    g = json.load(open(GRAMMAR_PATH))
    conf = collections.defaultdict(set)
    # steer the fuzzer only toward bugs that S8 showed can happen with real config-store behaviour; harness-model
    # artefacts would pull energy toward crashes the real device cannot have (FEEDBACK_ALL=1 keeps all)
    use = [f for f in findings if os.environ.get("FEEDBACK_ALL") == "1" or f["reach"].get("realistic_crash")]
    for f in use:
        if f["cwe"] in ("ORACLE-FP",) or f.get("artefact"):
            continue
        p = culprit_param(f)
        if p:
            conf[f["endpoint"]].add(p)
    fixed = 0
    inv = collections.defaultdict(list)
    for r, h in ROUTES.items():
        inv[h].append(r)
    # a URL is replaced only when a probe shows the layer-2 URL does not run the handler and the other one does
    cand = [(v, route_url(sorted(inv[v["handler"]])[0]), EP_HANDLER[route_url(sorted(inv[v["handler"]])[0])][1])
            for v in g.values() if v.get("handler") in GRAMMAR_URL_WRONG and inv.get(v["handler"])
            and route_url(sorted(inv[v["handler"]])[0]) in EP_HANDLER]
    with concurrent.futures.ThreadPoolExecutor(JOBS) as ex:
        res = list(ex.map(lambda c: (probe_handler(c[0]["url"], c[2]), probe_handler(c[1], c[2])), cand))
    URL_PROBE.update(candidates=len(cand), layer2_reached=sum(a for a, _ in res),
                     verified=sum((not a) and b for a, b in res), neither=sum((not a) and (not b) for a, b in res))
    for (v, alt, _), (a, b) in zip(cand, res):
        if not a and b:
            v["url_in_layer2"], v["url"] = v["url"], alt
            fixed += 1
    for v in g.values():
        if v.get("url") in conf:
            ps = conf[v["url"]]
            v["min_sink_dist"] = 0
            # information only: the layer-3 mutator picks the attacked parameter uniformly at random, so the
            # order of "params" has no effect and is left unchanged
            v["triage_confirmed_params"] = sorted(ps)
    json.dump(g, open(d + "/grammar.feedback.json", "w"), indent=1)
    seeds = sorted(glob.glob(SEEDS_DIR + "/*"))
    for s in seeds:
        shutil.copy(s, d + "/seeds/")
    n = 0
    for f in use:
        if f.get("near_miss"):
            open(f"{d}/seeds/triage_{f['id']}_nearmiss.raw", "wb").write(f["near_miss"])
            n += 1
    dic = open(DICT_PATH).read() if os.path.exists(DICT_PATH) else ""
    extra = sorted({p for ps in conf.values() for p in ps})
    open(d + "/dict.txt", "w").write(dic.rstrip("\n") + "\n" + "".join(f'triage_{i}="{p}="\n' for i, p in
                                                                          enumerate(extra)))
    open(d + "/run_feedback.sh", "w").write(
        "#!/bin/sh\n# Fuzz with triage feedback, through run_dispatch.sh's existing knobs (no code change):\n"
        "# grammar overlay (confirmed endpoints get min_sink_dist 0 -> more energy from the composite scheduler),\n"
        "# near-miss seeds (just below each crash threshold), the culprit parameter names in the dictionary, and the\n"
        "# layer-2 URLs that a probe showed never reach their handler replaced by the URL that does. Built only from\n"
        "# findings whose root cause also results under the realistic config model. Compare against a baseline run that also uses\n"
        "# SCHED=1, otherwise the scheduler, not the feedback, explains the difference.\n"
        f"D=$(cd \"$(dirname \"$0\")\" && pwd)\nSCHED=1 GRAMMAR=$D/grammar.feedback.json SEEDS=$D/seeds DICT=$D/dict.txt "
        f"exec {CORE}/harness/web_harness/run_dispatch.sh \"$@\"\n")
    os.chmod(d + "/run_feedback.sh", 0o755)
    return {"findings_used": len(use), "findings_total": len(findings), "endpoints": len(conf),
            "params": sum(len(v) for v in conf.values()), "near_miss_seeds": n, "grammar_urls_fixed": fixed}


def scores(truth, pred):
    import math
    n = len(truth)
    if not n:
        return {}
    C = collections.Counter(zip(pred, truth))
    P, T = collections.Counter(pred), collections.Counter(truth)
    purity = sum(max(v for (p, t), v in C.items() if p == pk) for pk in P) / n
    inv = sum(max(v for (p, t), v in C.items() if t == tk) for tk in T) / n
    f = 2 * purity * inv / (purity + inv) if purity + inv else 0
    c2 = lambda x: x * (x - 1) / 2  # noqa: E731
    idx = sum(c2(v) for v in C.values())
    a, b = sum(c2(v) for v in P.values()), sum(c2(v) for v in T.values())
    exp = a * b / c2(n) if n > 1 else 0
    mx = (a + b) / 2
    ari = (idx - exp) / (mx - exp) if mx != exp else 1.0
    return {"groups": len(P), "true": len(T), "purity": round(purity, 3), "inv_purity": round(inv, 3),
            "f": round(f, 3), "ari": round(ari, 3)}


def schemes(rows):
    return collections.OrderedDict([
        ("AFL unique crash files", [o["file"] for o in rows]),
        ("(endpoint, param) [triage_crashes phase 1]", [f"{o.get('endpoint_s1', o['endpoint'])} {o['param']}"
                                                         for o in rows]),
        ("faulting PC", [o.get("fault_pc") or o["file"] for o in rows]),
        ("caller PC [triage_crashes segloc rollup]",
         [("B " + (o.get("segloc_caller") or "?")) if o["family"] == "B" else ("A " + o["endpoint"]) for o in rows]),
        ("root-cause key (plan item 1)", [o["key"] for o in rows]),
        ("root-cause key + path merge (items 1+3)", [o["finding"] for o in rows]),
    ])


# ------------------------------------------------------------------ report
def advisory(f):
    d = f["diff"]
    lines = [f"# {f['id']}: {CWE_NAME.get(f['cwe'], f['cwe'])} ({f['cwe']}) in {f['handler']}", "",
             f"**Root-cause key:** `{f['key']}`", "",
             "**How sure:** sink evidence `" + str(f.get("sink_evidence")) + "` ("
             + {"oracle": "the injection oracle saw the command", "first-bad-write": "the bad write was observed",
                "copy-fault": "the crash is inside a copy routine", "symptom": "only the crash site is known; the bad "
                "write was not observed"}.get(f.get("sink_evidence"), "-")
             + "); the CWE is assigned by rule from that evidence, not checked by hand.", "",
             "## Root cause", ""]
    if f["family"] == "A":
        pv = f.get("provenance") or {}
        if pv.get("field"):
            lines += [f"The value of request parameter `{pv['field']}` reaches the command `{pv['cmd'][:160]}` "
                      f"through `{f.get('sink_fn')}` called at `{f.get('sink')}`; it {pv.get('structure_note')}.",
                      f"Trigger: {d.get('trigger', '-')}."]
        else:
            lines += [f"The harness injection oracle fired on `{pv.get('cmd', '')[:160]}`, but no request value is in "
                      f"the command: the metacharacter ({pv.get('metas_in_cmd')}) is a firmware constant. "
                      "Not a vulnerability (oracle false positive)."]
    else:
        lines += [f"`{f.get('sink_fn')}` called at `{f.get('sink')}` in `{f['handler']}` "
                  + (f"overwrites the saved return address of `{f.get('smashed_frame')}` "
                     f"(first bad write at `{f.get('first_bad_write_sym')}`)" if f.get("first_bad_write") else
                     f"faults at `{f.get('fault_sym')}` (`{f.get('insn')}`, address {f.get('fault_addr')})")
                  + f"; input source: `{f.get('input_source')}`"
                  + (f" ({f['source_note']})" if f.get("source_note") else "") + ".",
                  f"Trigger: {d.get('trigger', d.get('note', '-'))}."]
        if d.get("first_divergent_block"):
            lines.append(f"First block executed only by the crashing input: `{d['first_divergent_block']}` "
                         f"({d.get('divergent_blocks')} blocks differ).")
        if d.get("queue_non_crashing", {}).get("inputs"):
            q = d["queue_non_crashing"]
            lines.append(f"AFL queue: {q['inputs']} non-crashing inputs carry `{d['param']}`, longest {q['max_len']} B.")
    lines += ["", "## Reachability evidence", ""] + [f"- **{k}:** {v}" for k, v in f["reach"].items()
                                                     if k not in ("call_chain", "pre_auth_rehost", "realistic_crash")]
    lines += ["- **call chain (shadow stack, innermost first):**"] + [f"  - `{x}`" for x in f["reach"]["call_chain"]]
    lines += ["", "## Evidence", "",
              f"- Inputs: {f['members']} crash files from {', '.join(f['configs'])} ({len(f['trials'])} trial(s)); "
              f"candidate clusters merged: {len(f['candidate_keys'])}",
              f"- Reproduction (3 fresh runs: 2 with the injection oracle on, both must crash; 1 with it off): "
              f"{f['repro']}, family {f['family']}",
              f"- Crash sites seen for this root cause: {f['fault_pcs']}",
              f"- Path variants (sliced handler-to-sink blocks): {f['path_blocks']} blocks",
              f"- PoC: {f['poc_bytes_raw']} B -> {f['poc_bytes_min']} B (`poc_min.raw`, same root-cause key)",
              "", "```", f["poc_text"], "```"]
    return "\n".join(lines) + "\n"


QUEUES = {}


def finding_work(kc):
    k, c = kc
    # representative: a crash whose sink is the root-cause site itself (not a joined later symptom), reproducible,
    # smallest
    rep = min(c, key=lambda o: (bool(o.get("symptom_of")), o.get("sink_evidence") == "symptom", o["repro"] != "yes",
                                o["bytes"]))
    raw = open(rep["file"], "rb").read()
    mini, calls = minimise(rep)
    if os.environ.get("SKIP_DIFF") == "1" or rep["family"] == "H":
        diff, thr_in = {"note": "skipped"}, mini
    else:
        diff, thr_in = differential(rep, mini, QUEUES)
    reach = reachability(rep, thr_in, raw)
    near = None
    if diff.get("last_clean_len") is not None:
        p = diff["param"]
        v = next(x[4] for x in R.params(mini) if x[2] == p)
        near = R.set_value(mini, p, v[:diff["last_clean_len"]])
    return rep, raw, thr_in, calls, diff, reach, near


def main():
    specs = [a for a in sys.argv[1:] if "=" in a]
    if not specs and not os.environ.get("CVESET"):
        sys.exit(__doc__)
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    items, queues = corpus(specs)
    print(f"[rct] {len(items)} crash inputs from {len(specs)} run(s); {JOBS} workers", flush=True)
    with Pool(JOBS) as pool:
        res = pool.map(triage_one, items, chunksize=1)
    # a timeout or a single miss while JOBS processes share the CPU is not evidence of a hang or of flakiness:
    # every such verdict is re-run alone, after the parallel phase, and only the quiet verdict is kept
    for i, o in enumerate(res):
        if o["repro"] in ("hang", "flaky"):
            o2 = triage_one(items[i])
            o2["first_verdict_under_load"] = o["repro"]
            res[i] = o2
            print(f"[rct] re-run alone: {o['file']}: {o['repro']} under load -> {o2['repro']}", flush=True)
    t1 = time.time()
    conf = [o for o in res if o.get("key")]
    print(f"[rct] live: {collections.Counter(o['repro'] for o in res)} families "
          f"{collections.Counter(o['family'] for o in conf)} ({t1 - t0:.0f} s)", flush=True)
    for o in conf:
        o["path_sig"] = path_sig(o)
    # a symptom-only crash (no first bad write) joins the one overflow cluster with the same handler and input
    # source: the later crash site is downstream of that overflow
    reliable = collections.defaultdict(set)
    for o in conf:
        if " | symptom | " not in o["key"]:
            h, _, src, _ = o["key"].split(" | ")
            reliable[(h, src)].add(o["key"])
    n_sym = 0
    for o in conf:
        if " | symptom | " in o["key"]:
            h, _, src, _ = o["key"].split(" | ")
            cand = reliable.get((h, src), set())
            if len(cand) == 1 and src.startswith(("param:", "cfg:")):
                o["symptom_of"], o["key"] = o["key"], next(iter(cand))
                n_sym += 1
    print(f"[rct] {n_sym} symptom-only crashes joined their overflow cluster", flush=True)
    # item 1+3: candidate clusters -> root-cause key -> path merge
    thr = float(os.environ.get("PATH_SIM", "0.7"))
    bykey = collections.defaultdict(list)
    for o in conf:
        bykey[o["key"]].append(o)
    comps = []
    for k, g in bykey.items():
        for c in merge_by_path(g, thr):
            comps.append((k, c))
    comps.sort(key=lambda kc: -len(kc[1]))
    for n, (k, c) in enumerate(comps, 1):
        for o in c:
            o["finding"] = f"F{n:03d}"
    t2 = time.time()
    print(f"[rct] candidate clusters {len({o['candidate_key'] for o in conf})} -> root-cause keys {len(bykey)} -> "
          f"findings {len(comps)} (path similarity >= {thr})", flush=True)
    # per finding: minimal input, differential, reachability
    fdir = OUT + "/findings"
    shutil.rmtree(fdir, ignore_errors=True)
    os.makedirs(fdir)

    global QUEUES
    QUEUES = queues
    with Pool(JOBS) as pool:
        done = pool.map(finding_work, comps, chunksize=1)
    findings = []
    for (k, c), (rep, raw, mini, calls, diff, reach, near) in zip(comps, done):
        fid = c[0]["finding"]
        f = {kk: rep.get(kk) for kk in ("rc", "rc_oracle_off", "endpoint", "method", "family", "cwe", "handler", "handler_entry", "sink",
                                         "sink_fn", "input_source", "source_note", "first_bad_write", "first_bad_write_sym",
                                         "smashed_frame", "fault_sym", "insn", "fault_addr", "provenance", "stack",
                                         "regs", "state", "sink_evidence", "cwe_family", "heap", "cwe_before_heap")}
        f.update(id=fid, key=k, members=len(c), repro=collections.Counter(o["repro"] for o in c).most_common(1)[0][0],
                 configs=sorted({o["config"] for o in c}), trials=sorted({o["trial"] for o in c}),
                 found_at=[o["found_at"] for o in c],
                 first_found_after_s=min([o["found_after_s"] for o in c if o["found_after_s"] is not None] or [None],
                                         key=lambda x: (x is None, x)),
                 candidate_keys=sorted({o["candidate_key"] for o in c}),
                 fault_pcs=dict(collections.Counter(o.get("fault_pc") for o in c)),
                 cwes=dict(collections.Counter(o.get("cwe") for o in c)),
                 symptoms_joined=len([o for o in c if o.get("symptom_of")]),
                 path_blocks=sorted({len(o["path_sig"]) for o in c}), poc_bytes_raw=len(raw), poc_bytes_min=len(mini),
                 min_calls=calls, diff=diff, reach=reach, near_miss=near,
                 truth=sorted({o.get("truth") for o in c if o.get("truth")}),
                 poc_text=mini[:400].decode("latin-1"))
        d = f"{fdir}/{fid}"
        os.makedirs(d)
        f["dir"] = d
        open(d + "/poc_raw.raw", "wb").write(raw)
        open(d + "/poc_min.raw", "wb").write(mini)
        open(d + "/repro.sh", "w").write(
            "#!/bin/sh\n# replay the minimal PoC in a fresh process with the fuzzing harness only (no triage tools),\n"
            "# inside unifirm, with the run folder and core tree mounted as during triage (env: the harness switches)\n"
            + (f"# expect: exit 124 (timeout: {f['cwe']})\n" if f["family"] == "H" else
               "# expect: exit %s (the exit status seen in triage; 139 = SIGSEGV, 132 = SIGILL, 138 = SIGBUS; %s%s)\n"
               % ((f.get("rc") or [139])[0] if f["family"] == "A" else (f.get("rc_oracle_off") or 139), f["cwe"],
                  ", raised by the injection oracle" if f["family"] == "A" else ""))
            + "D=$(cd \"$(dirname \"$0\")\" && pwd)\n"
            + f"timeout {base.TIMEOUT} {base.QEMU} -L {ROOTFS} -E LD_PRELOAD={base.preload(base.LIBDL, base.HARN, base.GRAD)} "
            + ("" if f["family"] == "A" else "-E HARNESS_NO_CMD_ORACLE=1 ")
            + f"{HTTPD} {' '.join(TARGS)} < \"$D/poc_min.raw\"; echo exit=$?\n")
        os.chmod(d + "/repro.sh", 0o755)
        open(d + "/report.md", "w").write(advisory(f))
        json.dump({kk: v for kk, v in f.items() if kk not in ("near_miss", "poc_text")}, open(d + "/finding.json", "w"),
                  indent=1, default=str)
        findings.append(f)
    t3 = time.time()
    reg = update_registry(findings)
    for f in findings:                                   # add the stable registry id to each finding.json
        fj = f["dir"] + "/finding.json"
        d = json.load(open(fj)); d["registry_id"] = f.get("registry_id"); json.dump(d, open(fj, "w"), indent=1, default=str)
    fb = export_feedback(findings)
    # evaluation
    rows = [o for o in conf]
    sc = {n: {"groups": len(set(p))} for n, p in schemes(rows).items()}
    lab = [o for o in rows if o.get("truth")]
    sc_truth = {n: scores([o["truth"] for o in lab], p) for n, p in schemes(lab).items()} if lab else {}
    sc_root = {n: scores([o["truth_root"] for o in lab], p) for n, p in schemes(lab).items()} if lab else {}
    with open(OUT + "/crashes.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "config", "trial", "file", "bytes", "repro", "family", "candidate_key", "handler", "sink",
                    "sink_fn", "input_source", "cwe", "fault_pc", "segloc_caller", "path_blocks", "finding", "truth",
                    "secs"])
        for o in res:
            w.writerow([o["id"], o["config"], o["trial"], os.path.basename(o["file"]), o["bytes"], o["repro"],
                        o["family"], o["candidate_key"], o.get("handler"), o.get("sink"), o.get("sink_fn"),
                        o.get("input_source"), o.get("cwe"), o.get("fault_pc"), o.get("segloc_caller"),
                        len(o.get("path_sig") or ()), o.get("finding"), o.get("truth"), o["secs"]])
    summ = {"inputs": len(res), "confirmed": len(conf), "findings": len(findings), "registry_keys": len(reg),
            "repro": dict(collections.Counter(o["repro"] for o in res)),
            "cwe": dict(collections.Counter(f["cwe"] for f in findings)), "feedback": fb,
            "schemes_all_confirmed": sc, "schemes_vs_cve_truth": sc_truth, "schemes_vs_cve_root": sc_root,
            "timing_s": {"live+context": round(t1 - t0), "grouping": round(t2 - t1), "per_finding": round(t3 - t2),
                         "total": round(time.time() - t0)}}
    json.dump(summ, open(OUT + "/summary.json", "w"), indent=1)
    open(OUT + "/summary.md", "w").write(summary_md(summ, findings, res))
    print(open(OUT + "/summary.md").read())


def summary_md(s, findings, res):
    L = ["# rctriage summary", "",
         f"Inputs {s['inputs']}, confirmed {s['confirmed']}, findings {s['findings']}, registry keys {s['registry_keys']}; "
         f"reproduction {s['repro']}; time {s['timing_s']}", "",
         "## Grouping schemes on the same confirmed crashes", "", "| scheme | groups |", "|---|---|"]
    L += [f"| {n} | {v['groups']} |" for n, v in s["schemes_all_confirmed"].items()]
    for title, k in (("one label per documented trigger", "schemes_vs_cve_truth"),
                     ("one label per root cause: entry points into one vulnerable helper count once", "schemes_vs_cve_root")):
        if s.get(k):
            L += ["", f"## Against the CVE ground-truth set (cveset.py): {title}", "",
                  "| scheme | groups | true | purity | inv. purity | F | ARI |", "|---|---|---|---|---|---|---|"]
            L += [f"| {n} | {v['groups']} | {v['true']} | {v['purity']} | {v['inv_purity']} | {v['f']} | {v['ari']} |"
                  for n, v in s[k].items() if v]
    sh = collections.defaultdict(lambda: [set(), []])
    for f in findings:
        if f.get("sink"):
            sh[(f["sink"], f.get("sink_fn"))][0].add(f["handler"])
            sh[(f["sink"], f.get("sink_fn"))][1].append(f["id"])
    shared = [(k, v) for k, v in sh.items() if len(v[0]) > 1]
    if shared:
        L += ["", "## Shared sink sites (one vulnerable call site reached from several handlers)", "",
              "| sink call site | function | handlers | findings |", "|---|---|---|---|"]
        L += [f"| {k[0]} | {k[1]} | {', '.join(sorted(v[0]))} | {', '.join(v[1])} |" for k, v in
              sorted(shared, key=lambda kv: -len(kv[1][0]))]
    src = collections.Counter((f.get("input_source") or "?").split(" ")[0].split(":")[0] for f in findings)
    L += ["", f"Input sources of the findings: {dict(src)}; realistic config, same root cause: "
          f"{sum(1 for f in findings if f['reach'].get('realistic_crash'))}/{len(findings)}; pre-auth in rehost: "
          f"{sum(1 for f in findings if f['reach'].get('pre_auth_rehost'))}/{len(findings)}"]
    L += ["", f"Layer-2 grammar URLs (probed by a plain request, handler entry executed?): {URL_PROBE}. Only the "
          "'verified' ones (layer-2 URL does not run the handler, the other URL does) are replaced in the feedback "
          "grammar."]
    L += ["", f"Feedback export: {s['feedback']}", "", "## Findings", "",
          "| id | CWE | handler | sink (call site) | input source | inputs | configs | trigger | pre-auth (rehost) | "
          "realistic config | truth |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for f in findings:
        L.append(f"| {f['id']} | {f['cwe']} | {f['handler']} | {f.get('sink_fn')} @ {f.get('sink')} | "
                 f"{(f.get('input_source') or '-')[:60]} | {f['members']} | {','.join(f['configs'])} | "
                 f"{f['diff'].get('trigger', f['diff'].get('note', '-'))} | {f['reach'].get('pre_auth_rehost')} | "
                 f"{f['reach'].get('realistic_crash')} | {','.join(f['truth']) or '-'} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
