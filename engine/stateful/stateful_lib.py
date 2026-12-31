#!/usr/bin/env python3
"""Shared runtime helpers for STATEFUL inference: build HTTP requests, run httpd
under the stateful harness (qemu-arm) to capture the resolved-key event log and
response class, and run afl-showmap for firmware-only edge coverage.

All runs are deterministic (qemu-user has no ASLR). Nothing here touches any
existing repo folder; it only reads rootfs/the toolchain and writes under work/.
"""
import os, re, subprocess, hashlib

HERE   = os.path.dirname(os.path.abspath(__file__))
# paths come from env (run.sh stateful stage); defaults = this folder (rootfs/ symlink, out/, seeds/, work/)
OUTD   = os.environ.get("STATEFUL_OUT", HERE)          # out/, seeds/, work/ are written here
ROOTFS = os.environ.get("ROOTFS", os.path.join(HERE, "rootfs"))
HTTPD  = ROOTFS + os.environ.get("STATEFUL_TARGET", "/bin/httpd")
DL     = ROOTFS + os.environ.get("GUEST_LIBDL", "/lib/libdl.so.0")
HARN   = os.environ.get("STATEFUL_HARN", os.path.join(HERE, "libharness_stateful.so"))
QEMU   = os.environ.get("QEMU", "qemu-arm-static")
AFLDIR = os.environ.get("AFL_PATH", "/afl")
SHOWMAP= os.path.join(AFLDIR, "afl-showmap") if os.path.exists(os.path.join(AFLDIR, "afl-showmap")) else "afl-showmap"
L2     = os.environ.get("L2", os.path.join(HERE, "..", "static_analysis", "out"))   # layer2 output (grammar.json, httpd.json)
WORK   = os.path.join(OUTD, "work")
os.makedirs(os.path.join(OUTD, "out"), exist_ok=True)
os.makedirs(WORK, exist_ok=True)

def _inst_ranges():
    env = os.path.join(OUTD, "out", "inst_ranges.env")
    for ln in open(env):
        if ln.startswith("AFL_QEMU_INST_RANGES="):
            return ln.strip().split("=", 1)[1]
    raise RuntimeError("inst_ranges.env missing; run capture_maps.sh")
INST_RANGES = _inst_ranges()

# ---------------- request synthesis ----------------
def _val_for(param):
    p = param.lower()
    if "security" in p: return "wpapsk"
    if "ssid" in p and "security" not in p: return "TRUMANNET"
    if any(s in p for s in ("psk","pwd","pass","wrlpwd")) or p.endswith("key"): return "truman123456"
    if "mac" in p and "filter" not in p and "mode" not in p: return "11:22:33:44:55:66"
    if p.endswith("ip") or p == "ip" or "ipaddr" in p: return "192.168.0.123"
    if any(s in p for s in ("name","host")): return "trumanval"
    if any(s in p for s in ("time","port","num","rate","len","speed","band")): return "8"
    if any(p.endswith(s) for s in ("en","enable","flag","mode","type","id")): return "1"
    return "1"

def build_getter(url, cookie=True):
    c = "Cookie: password=x\r\n" if cookie else ""
    return ("GET %s HTTP/1.1\r\nHost: 192.168.0.1\r\n%sConnection: close\r\n\r\n" % (url, c)).encode()

def build_setter(url, params, cookie=True, strip_values=False):
    pairs = []
    for p in params:
        if not p or " " in p: continue          # skip malformed grammar tokens like "psk psk2"
        v = "" if strip_values else _val_for(p)
        pairs.append("%s=%s" % (p, v))
    body = "&".join(pairs)
    c = "Cookie: password=x\r\n" if cookie else ""
    return (("POST %s HTTP/1.1\r\nHost: 192.168.0.1\r\n%s"
             "Content-Type: application/x-www-form-urlencoded\r\n"
             "Content-Length: %d\r\nConnection: close\r\n\r\n%s")
            % (url, c, len(body), body)).encode()

def concat(*reqs):
    return b"".join(reqs)

# endpoint request builder driven by grammar + recovered websGetVar names
import json as _json
_GRAM = _json.load(open(os.path.join(L2, "grammar.json")))
_REQP = _json.load(open(os.path.join(OUTD, "out", "req_params.json"))) if \
        os.path.exists(os.path.join(OUTD, "out", "req_params.json")) else {}

def endpoint_request(name, strip_values=False, overrides=None):
    """Build the HTTP request for endpoint `name`. Sources (setter/action) are
    POSTed with their REAL request params (websGetVar names, else grammar);
    targets (getter_action) are bare GETs so their NVRAM reads stay clean."""
    meta = _GRAM[name]; url = meta["url"]; role = meta.get("role")
    if role in ("setter", "action"):
        webs = _REQP.get(name, {}).get("webs", [])
        params = webs if webs else [p for p in meta.get("params", []) if p and " " not in p]
        if overrides:
            # keep order, apply value overrides by exact param name
            pairs = []
            for p in params:
                v = "" if strip_values else overrides.get(p, _val_for(p))
                pairs.append("%s=%s" % (p, v))
            c = "Cookie: password=x\r\n"
            body = "&".join(pairs)
            return (("POST %s HTTP/1.1\r\nHost: 192.168.0.1\r\n%sContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s") % (url, c, len(body), body)).encode()
        return build_setter(url, params, strip_values=strip_values)
    return build_getter(url)

# ---------------- execution: event log + response class ----------------
_LOG_RE = re.compile(rb"\[RESP\]HTTP/\d\.\d\s+(\d{3})")
def run_log(input_bytes, tag):
    """Run httpd once under qemu-arm; return (events, resp_status).
    events = list of (op, sub, key, val, extra). resp_status = status of the LAST
    (i.e. the fuzzed) response, or None."""
    logp = os.path.join(WORK, "ev_%s.log" % tag)
    if os.path.exists(logp): os.remove(logp)
    stderr = b""
    try:
        p = subprocess.run(
            [QEMU, "-L", ROOTFS,
             "-E", "LD_PRELOAD=%s:%s" % (DL, HARN),
             "-E", "STATEFUL_LOG=%s" % logp,
             "-E", "HARNESS_RESP=1",
             HTTPD],
            input=input_bytes, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            timeout=15, start_new_session=True)
        stderr = p.stderr
    except subprocess.TimeoutExpired as e:        # a handler that blocks in its loop
        stderr = e.stderr or b""
    statuses = _LOG_RE.findall(stderr)
    resp = statuses[-1].decode() if statuses else None
    events = []
    if os.path.exists(logp):
        for ln in open(logp, "r", errors="replace"):
            f = ln.rstrip("\n").split("\t")
            if len(f) >= 5:
                op, sub, key, val, extra = f[0], f[1], f[2], f[3], f[4]
                try: sub = int(sub)
                except: continue
                try: extra = int(extra)
                except: extra = -999
                events.append((op, sub, key, val, extra))
    return events, resp

# ---------------- execution: coverage (afl-showmap, firmware-only) ----------------
_MAP_CACHE = {}
def run_map_cached(input_bytes):
    """Deterministic edge set, memoized by input bytes (qemu-user has no ASLR)."""
    h = hashlib.md5(input_bytes).hexdigest()
    if h not in _MAP_CACHE:
        _MAP_CACHE[h] = run_map(input_bytes, h[:12])
    return _MAP_CACHE[h]

def run_map(input_bytes, tag):
    """Return the set of firmware edge ids reached (afl-showmap -Q -e)."""
    inp = os.path.join(WORK, "in_%s.bin" % tag)
    out = os.path.join(WORK, "map_%s.txt" % tag)
    open(inp, "wb").write(input_bytes)
    env = dict(os.environ)
    env.update({
        "AFL_PATH": AFLDIR,
        "QEMU_LD_PREFIX": ROOTFS,
        "AFL_PRELOAD": "%s:%s" % (DL, HARN),
        "AFL_MAP_SIZE": env.get("AFL_MAP_SIZE", "131072"),
        "AFL_QEMU_INST_RANGES": INST_RANGES,
        "AFL_QUIET": "1",
        "UNIFIRM_GRAD_DISABLE": "1",
    })
    try:
        with open(inp, "rb") as fh:
            subprocess.run([SHOWMAP, "-Q", "-q", "-e", "-o", out, "-t", "6000",
                            "--", HTTPD],
                           stdin=fh, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           env=env, timeout=40, start_new_session=True)
    except subprocess.TimeoutExpired:
        pass
    edges = set()
    if os.path.exists(out):
        for ln in open(out):
            ln = ln.strip()
            if ln: edges.add(ln.split(":")[0])
    return edges

def tag_for(s):
    return hashlib.md5(s.encode()).hexdigest()[:12]
