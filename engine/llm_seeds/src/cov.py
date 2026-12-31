#!/usr/bin/env python3
"""
cov.py - REAL coverage + sink/handler detection for the AC15 httpd harness.

Runs a candidate request through the *real* desock harness under qemu-arm-static
with block-execution tracing (-d exec,nochain), then:
  * extracts every executed guest basic-block PC,
  * keeps only blocks inside AFL_QEMU_INST_RANGES (httpd + libCfm + libcommon +
    the Layer-4 gradient hook; uClibc/libc excluded -- identical scoping to the
    real UNIFIRM campaign in harness/web_harness/run_dispatch.sh),
  * derives AFL-style directed edges hash(prev_bb, cur_bb),
  * detects which /goform/ handler functions and which dangerous sink callsites
    were reached (from layer2 grammar.json / sinks.json).

This is the SAME substrate the engine uses (same libharness.so, same grad hook,
same INST_RANGES); here we just read coverage with qemu's own tracer instead of
afl-qemu-trace, so no qemuafl build is needed. Deterministic: qemu-user maps the
guest libraries at fixed addresses (see harness/web_harness/maps.real.txt), so edge sets are
reproducible across runs (verified by tools/selftest).
"""
import os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EXT  = os.path.dirname(HERE)                       # engine/llm_seeds
ROOT = os.path.dirname(os.path.dirname(EXT))       # code root (the folder with run.sh)
# paths from env (run.sh llm stage); defaults = the core tree (this file is core/engine/llm_seeds/src/cov.py)
ROOTFS = os.environ.get("ROOTFS", os.path.join(ROOT, "rootfs"))
QEMU    = os.environ.get("QEMU", "/usr/bin/qemu-arm-static")
LIBDL   = ROOTFS + os.environ.get("GUEST_LIBDL_REL", "/lib/libdl.so.0")
HARNESS = os.environ.get("HARNESS_PRELOAD", os.path.join(ROOT, "harness", "web_harness", "libharness.so"))
GRAD    = os.environ.get("GRAD_SO", os.path.join(ROOT, "engine", "gradient_feedback", "libdispatch_grad.uclibc.so"))
TARGET  = ROOTFS + os.environ.get("TARGET_REL", "/bin/httpd")
MODULES = os.environ.get("MODULES", "bin/httpd lib/libCfm.so lib/libcommon.so").split()


def _maps():
    """instrumented ranges (executable segments of MODULES + grad.so) and module load bases, from the guest's own
    /proc/self/maps under this exact preload (harness/web_harness/harness.c HARNESS_DUMPMAPS); addresses shift whenever a
    preloaded .so changes size, so they are read at start-up instead of being fixed numbers"""
    fd, mp = tempfile.mkstemp(prefix="llm_maps_"); os.close(fd)
    subprocess.run([QEMU, "-L", ROOTFS, "-E", f"LD_PRELOAD={LIBDL}:{HARNESS}:{GRAD}", "-E", f"HARNESS_DUMPMAPS={mp}",
                    TARGET], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    rng, base = [], {}
    wanted = {os.path.basename(m): os.path.basename(m).split(".so")[0] for m in MODULES}
    wanted[os.path.basename(GRAD)] = "grad"
    for l in open(mp, errors="replace"):
        f = l.split()
        if len(f) < 6:
            continue
        name = os.path.basename(f[5])
        if name not in wanted:
            continue
        lo, hi = (int(x, 16) for x in f[0].split("-"))
        lbl = wanted[name]
        if int(f[2], 16) == 0:
            base.setdefault(lbl, 0 if lo < 0x100000 else lo)     # non-PIE server: offsets are absolute
        if "x" in f[1]:
            rng.append((lo, hi))
    os.unlink(mp)
    return sorted(rng), base


INST_RANGES, MODULE_BASE = _maps()

_PC_RE = re.compile(rb"\[[0-9a-f]{8}/([0-9a-f]+)/")


def _in_ranges(a):
    for lo, hi in INST_RANGES:
        if lo <= a < hi:
            return True
    return False


def run_trace(request_bytes, timeout=40, extra_env=None):
    """Run one request through the harness with block tracing. Returns the list
    of in-range guest block PCs in execution order (plus raw exit code)."""
    tf = tempfile.NamedTemporaryFile(prefix="qtrace_", suffix=".log", delete=False)
    logpath = tf.name
    tf.close()
    env = {
        "LD_PRELOAD": f"{LIBDL}:{HARNESS}:{GRAD}",
    }
    if extra_env:
        env.update(extra_env)
    cmd = [QEMU, "-L", ROOTFS, "-d", "exec,nochain", "-D", logpath]
    for k, v in env.items():
        cmd += ["-E", f"{k}={v}"]
    cmd += [TARGET]
    try:
        p = subprocess.run(cmd, input=request_bytes,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = -9
    blocks = []
    try:
        with open(logpath, "rb") as f:
            data = f.read()
        for m in _PC_RE.finditer(data):
            a = int(m.group(1), 16)
            if _in_ranges(a):
                blocks.append(a)
    finally:
        try: os.unlink(logpath)
        except OSError: pass
    return blocks, rc


def edges_of(blocks):
    """AFL-style edge set: hash of (prev_bb, cur_bb) consecutive in-range pairs."""
    es = set()
    prev = 0
    for b in blocks:
        # AFL: cur_loc ^ (prev_loc >> 1) ; use full addrs (no bitmap wrap here)
        es.add(((prev >> 1) ^ b) & 0xFFFFFFFF)
        prev = b
    return es


def load_handlers(grammar_path):
    import json
    g = json.load(open(grammar_path))
    hs = {}
    for ep, v in g.items():
        if v.get("kind") == "goform" and v.get("handler_addr"):
            try:
                hs[v["handler"]] = int(v["handler_addr"], 16)
            except (ValueError, TypeError):
                pass
    return hs


def load_sinks(sinks_path):
    import json
    raw = json.load(open(sinks_path))
    out = []
    for s in raw:
        mod = s.get("module", "httpd")
        base = MODULE_BASE.get(mod)
        if base is None:
            continue
        try:
            off = int(s.get("callsite_off", "0"), 16)
        except (ValueError, TypeError):
            continue
        out.append({
            "addr": base + off,
            "sink": s.get("sink"),
            "func": s.get("func"),
            "module": mod,
            "cmd_exec": bool(s.get("cmd_exec")),
            "dangerous_arg": s.get("dangerous_arg"),
        })
    return out


def reached_handlers(block_set, handlers, tol=2):
    """A handler is 'reached' iff its entry address appears as an executed block
    START. GoAhead calls the form handler via bl/blx to handler_addr, so the
    function entry is always a fresh basic block whose start == handler_addr
    (verified: formGetRouterStatus@0x5db4c appears exactly in the trace). `tol`
    tolerates a Thumb low-bit / off-by-one. Exact match avoids the false
    positives of span-binning against the dense GoAhead framework code."""
    hit = set()
    for name, a in handlers.items():
        for d in range(tol + 1):
            if (a + d) in block_set or (a - d) in block_set:
                hit.add(name)
                break
    return hit


def reached_sinks(block_set, sinks, window=0x60):
    """A sink callsite is 'reached' if an executed block begins within `window`
    bytes before it (the block that contains the call starts at/just before the
    callsite). Blocks are logged at their start address by qemu -d exec."""
    hit = []
    bs = sorted(block_set)
    import bisect
    for s in sinks:
        a = s["addr"]
        i = bisect.bisect_right(bs, a) - 1
        if i < 0:
            continue
        if a - bs[i] <= window:
            hit.append(s)
    return hit
