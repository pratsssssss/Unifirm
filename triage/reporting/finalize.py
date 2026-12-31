#!/usr/bin/env python3
"""finalize.py: turn the stage outputs of one run.sh run into the deliverable folder (findings/ + metrics/).

  python3 -I triage/reporting/finalize.py --out <output folder> --fw <firmware file> --secs N [--code /work]

Reads  <out>/work/ : 6_triage + 9_web (web findings, drafted by run.sh and make_reports.py), 7_rootcause (root cause,
                     minimal inputs), 4_baseline / 5_dispatch (web campaigns), 8_nonnet/<target>/ (non-network campaigns),
                     8_netsvc/<target>/ (network-service campaigns: daemons fed through harness/netin, replay.json),
                     replay.env (how to start the web server under the harness).
Writes <out>/findings/<id>_<target>_<where>/  poc.raw  repro.sh  finding.txt  crash_input.raw  extra/
       <out>/findings.csv, <out>/metrics/engine.csv + coverage_*.csv, <out>/rootcause/

Every finding gets: the minimal input (rctriage's, kept only if it still crashes the same way twice), a repro script
that works inside the image and, from a host, starts the image itself (no network), the CWE and crash type, the
affected binary and function, a reachability note (web: replayed WITHOUT its login cookie to say pre- or post-auth),
and a prior-art check against triage/reporting/prior_art.tsv (documented bugs, frozen offline).
"""
import argparse
import collections
import concurrent.futures
import csv
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--fw", required=True)
ap.add_argument("--secs", default="0")
ap.add_argument("--code", default="/work")
ap.add_argument("--image", default=os.environ.get("UNIFIRM_IMAGE", "unifirm:1.0"))
A = ap.parse_args()
OUT = os.path.abspath(A.out)
WORK = os.path.join(OUT, "work")
MET = os.path.join(OUT, "metrics")
CODE = A.code
FW_NAME = os.path.splitext(os.path.basename(A.fw))[0]
QEMU = shutil.which("qemu-arm-static") or "qemu-arm-static"
os.makedirs(MET, exist_ok=True)


# architecture of the image (run.sh arch stage, 0_unpack/arch.env). ARM images: exactly the previous settings.
def _arch_env():
    env = {}
    try:
        for line in open(os.path.join(WORK, "0_unpack", "arch.env"), encoding="utf-8"):
            k, _, v = line.rstrip("\n").partition("=")
            if k:
                env[k] = (shlex.split(v) or [""])[0]
    except (OSError, ValueError):
        pass
    return env


ARCH = _arch_env()
ARCH_FAMILY = ARCH.get("ARCH_FAMILY") or "arm32le"
if ARCH_FAMILY != "arm32le" and ARCH.get("QEMU_USER"):
    QEMU = ARCH["QEMU_USER"]
QEMU_NAME = os.path.basename(QEMU).replace("-static", "")
sys.path.insert(0, os.path.join(CODE, "harness", "architecture"))
try:
    import targets as _targets               # adapter registry (harness/architecture/targets.py)
    REGISTRY = _targets.BY_ID
except ImportError:
    REGISTRY = {}
sys.path.insert(0, HERE)
import netsvc_replay  # noqa: E402  (8_netsvc replays: triage/reporting/netsvc_replay.py)

# network-service campaigns of this run: adapter -> (campaign folder, replay.json content)
NETSVC = {}
NN_DIRS = (("8_nonnet", "nonnet"), ("8_netsvc", "netsvc"))


def read(p, mode="r"):
    try:
        with open(p, mode, **({} if "b" in mode else {"errors": "replace"})) as f:
            return f.read()
    except OSError:
        return None


def kv_file(p):
    d = {}
    for line in (read(p) or "").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def stats(path):
    d = {}
    for line in (read(path) or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d[k.strip()] = v.strip()
    return d


def rc_norm(rc):
    return 128 - rc if rc < 0 else rc


CWE_NAME = {"CWE-78": "OS command injection", "CWE-121": "stack-based buffer overflow", "CWE-122": "heap-based buffer overflow",
            "CWE-119": "improper restriction of operations within the bounds of a memory buffer", "CWE-125": "out-of-bounds read",
            "CWE-787": "out-of-bounds write", "CWE-476": "NULL pointer dereference", "CWE-617": "reachable assertion",
            "CWE-835": "infinite loop"}


def engine_of(found_by):
    """dispatch / baseline / 'baseline+dispatch' (as the draft writes it) -> ours / baseline / both."""
    parts = set(re.split(r"[+, ]+", found_by.replace("both", "baseline+dispatch").replace("ours", "dispatch")))
    ours, base = "dispatch" in parts, "baseline" in parts
    return "both" if ours and base else "ours" if ours else "baseline" if base else found_by or "?"


def clean(s, n=60):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")[:n]


# ------------------------------------------------------------------ prior art
def load_prior_art():
    rows = []
    for line in (read(os.path.join(HERE, "prior_art.tsv")) or "").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        f = line.split("\t")
        if len(f) >= 4:
            rows.append(dict(handler=f[0], param=f[1], cls=f[2], id=f[3], note=f[4] if len(f) > 4 else ""))
    return rows


PRIOR = load_prior_art()


def prior_art(handler_names, param, cwe):
    """(known?, text). handler_names: route name(s) of the finding (e.g. WriteFacMac, formWriteFacMac)."""
    names = {h.lower() for h in handler_names if h}
    names |= {h.lower()[4:] for h in names if h.startswith("form")}
    best = None
    for r in PRIOR:
        if r["handler"].lower() in names or ("form" + r["handler"]).lower() in names:
            if r["param"] in ("*", param):
                same = cwe and cwe in r["cls"]
                if best is None or (same and not best[1]):
                    best = (r, bool(same))
    if best:
        r = best[0]
        return True, f"known: same handler and parameter as {r['id']} ({r['cls']}; {r['note']})"
    return False, f"no match among {len(PRIOR)} documented issues of this firmware family (triage/reporting/prior_art.tsv)"


# ------------------------------------------------------------------ web
RENV = kv_file(os.path.join(WORK, "replay.env"))


def web_cmd():
    rootfs = RENV["ROOTFS"]
    pre = ":".join([rootfs + RENV.get("GUEST_LIBDL", "/lib/libdl.so.0"),
                    f"{CODE}/harness/web_harness/libharness.so", f"{CODE}/engine/gradient_feedback/libdispatch_grad.uclibc.so"])
    return [QEMU, "-L", rootfs, "-E", "LD_PRELOAD=" + pre, rootfs + RENV["TARGET"]] + shlex.split(RENV.get("TARGET_ARGS", ""))


def web_replay(data, extra=None):
    env = dict(os.environ)
    for tok in shlex.split(RENV.get("HARNESS_ENV", "")):
        if "=" in tok:
            k, v = tok.split("=", 1)
            env[k] = v
    env.update(extra or {})
    for d in RENV.get("HOST_DIRS", "").split():
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass
    try:
        p = subprocess.run(web_cmd(), input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=20)
        return rc_norm(p.returncode)
    except subprocess.TimeoutExpired:
        return 124


def strip_cookie(raw):
    out = []
    for line in raw.split(b"\r\n"):
        if line.lower().startswith(b"cookie:"):
            continue
        out.append(line)
    return b"\r\n".join(out)


def repro_web(finding_dir_name):
    he = RENV.get("HARNESS_ENV", "")
    he = re.sub(r"HARNESS_DEFAULTS_FILE=\S*/([^/\s]+)", r'HARNESS_DEFAULTS_FILE="$out/work/0_unpack/\1"', he)
    hosts = RENV.get("HOST_DIRS", "")
    return f"""#!/usr/bin/env bash
# Replays poc.raw against the firmware's own web server ({RENV['TARGET']}) under qemu-arm (user-mode emulation) with the
# same harness the fuzzer used. Prints REPRODUCED when the server crashes: exit code 139 = SIGSEGV (124 = timeout).
# Works inside the image; from a host it starts the image itself (no network): ./repro.sh
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/../.." && pwd)                 # the run's output folder
if [ -z "${{IN_IMAGE:-}}" ]; then               # CODE_DIR=<code folder> mounts it at /work (only needed with an image that has no code in it)
  exec docker run --rm -i --network none --user "$(id -u):$(id -g)" -e IN_IMAGE=1 -e HOME=/tmp ${{CODE_DIR:+-v "$CODE_DIR":/work:ro}} \\
    -v "$out":/r:ro --entrypoint bash "${{UNIFIRM_IMAGE:-{A.image}}}" "/r/findings/$(basename "$here")/repro.sh"
fi
CODE=${{CODE:-{CODE}}}
R="$out/work/0_unpack/rootfs"
for d in {hosts or ':'}; do mkdir -p "$d" 2>/dev/null; done
timeout 20 env {he} qemu-arm-static -L "$R" \\
  -E LD_PRELOAD="$R{RENV.get('GUEST_LIBDL', '/lib/libdl.so.0')}:$CODE/harness/web_harness/libharness.so:$CODE/engine/gradient_feedback/libdispatch_grad.uclibc.so" \\
  "$R{RENV['TARGET']}" {RENV.get('TARGET_ARGS', '')} < "$here/poc.raw" > /dev/null 2>&1
rc=$?
echo "exit code: $rc"
if [ "$rc" -eq 139 ]; then echo "REPRODUCED (SIGSEGV)"; exit 0; fi
echo "NOT reproduced"; exit 1
"""


def parse_draft(path):
    d = {}
    cur = None
    for line in (read(path) or "").splitlines():
        m = re.match(r"^([a-zA-Z ]+?):\s+(.*)$", line)
        if m and len(m.group(1)) < 24:
            cur = m.group(1).strip()
            d[cur] = m.group(2).strip()
        elif cur and line.startswith(" "):
            d[cur] += " " + line.strip()
    return d


def web_one(fd, rows, rootcause):
    """Replays and checks for one drafted web finding; returns its dict. Writes no shared state."""
    name = os.path.basename(fd)
    fid = name.split("_", 1)[0]
    tri_name = name.split("_", 1)[1] if "_" in name else name
    row = rows.get(fid, {})
    draft = parse_draft(os.path.join(fd, "finding.txt"))
    crash = read(os.path.join(fd, "input.raw"), "rb") or b""
    # affected binary / function and the rctriage finding (minimal input) from the root-cause link
    rc = rootcause.get(tri_name, "")
    m = re.match(r"(\S+) (\S+) \((\S+?)\)\s+(CWE-\d+)?\s*\(rctriage (F\d+)", rc)
    handler, loc, sink, rc_id = (m.group(1), m.group(2), m.group(3), m.group(5)) if m else ("", "", "", "")
    minimal, minimized = crash, False
    if rc_id:
        cand = read(os.path.join(WORK, "7_rootcause", "findings", rc_id, "poc_min.raw"), "rb")
        if cand and len(cand) < len(crash) and web_replay(cand) == 139 and web_replay(cand) == 139:
            minimal, minimized = cand, True
    # reproducibility of the PoC we ship: twice
    reps = [web_replay(minimal) for _ in range(2)]
    reproduced = all(r == 139 for r in reps)
    # pre- or post-auth, and the realistic-config check: taken from rctriage when the finding is linked to one.
    # rctriage replays without the Cookie header AND without the harness's own login (HARNESS_NOPRIME=1; the
    # harness otherwise logs in first, so a PoC without a cookie would still run logged in) and calls it pre-auth
    # only if the SAME root-cause key results; likewise for the realistic config model (MODEL_REAL=1).
    rj = read(os.path.join(WORK, "7_rootcause", "findings", rc_id, "finding.json")) if rc_id else None
    rcf = json.loads(rj) if rj else {}
    rreach = rcf.get("reach") or {}
    if rreach.get("pre_auth_rehost") is not None:
        auth, auth_test = ("pre" if rreach["pre_auth_rehost"] else "post"), "same-root-cause"
    else:
        # no rctriage root cause for this finding: fall back to a crash-only test (any SIGSEGV without login),
        # weaker than rctriage's, and say so in findings.csv / finding.txt
        auth = "pre" if web_replay(strip_cookie(minimal), {"HARNESS_NOPRIME": "1"}) == 139 else "post"
        auth_test = "crash-only"
    realistic = {True: "yes", False: "no"}.get(rreach.get("realistic_crash"), "untested")
    ep, prm, method = row.get("endpoint", ""), row.get("param", ""), row.get("method", "")
    # triage names a crash file after its FIRST request; fuzzer files often hold several (request sequences), and
    # the shipped PoC is rctriage's minimal one = the request that really crashes. Name the finding after it.
    pm = re.match(rb"(GET|POST|PUT|DELETE|HEAD) (\S+)", minimal)
    if pm and pm.group(2).split(b"?")[0].decode("latin-1") != ep:
        method, ep = pm.group(1).decode(), pm.group(2).split(b"?")[0].decode("latin-1")
        src = rcf.get("input_source") or ""
        prm = src.split(":", 1)[1].split(",")[0] if src.startswith(("param:", "cfg:")) else "-"
    route = ep.rsplit("/", 1)[-1]
    # make_reports.py's cwe_classifier carries rctriage's evidence-based CWE when one is linked; the triage
    # column "cwe" is only the family (CWE-121 / CWE-78)
    cc = row.get("cwe_classifier") or ""
    cwe = (cc if cc.startswith("CWE-") else "") or row.get("cwe") or draft.get("classification", "").split(" ")[0]
    known, pa = prior_art([route, handler], prm, cwe)
    return dict(kind="web", draft_dir=fd, draft=draft, row=row, crash=crash, poc=minimal, minimized=minimized,
                    reproduced=reproduced, auth=auth, auth_test=auth_test, realistic=realistic,
                    handler=handler, loc=loc, sink=sink, rc_id=rc_id,
                    endpoint=ep, param=prm, method=method, cwe=cwe, known=known, prior=pa,
                    where=clean(route + ("_" + prm if prm and prm != "-" else ""), 40))


def web_findings():
    draft_dir = os.path.join(WORK, "9_web")
    if not os.path.isdir(os.path.join(draft_dir, "findings")) or not RENV:
        return []
    rows = {r["id"]: r for r in csv.DictReader(open(os.path.join(draft_dir, "findings.csv"), encoding="utf-8"))} \
        if os.path.isfile(os.path.join(draft_dir, "findings.csv")) else {}
    rootcause = {}
    for line in (read(os.path.join(WORK, "6_triage", "rootcause.tsv")) or "").splitlines():
        f = line.split("\t")
        if len(f) >= 2:
            rootcause[f[0]] = f[1]
    fds = sorted(glob.glob(os.path.join(draft_dir, "findings", "F*")))
    jobs = max(1, int(os.environ.get("FINALIZE_JOBS", "1")))   # 1 = old behaviour
    if jobs > 1:
        with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
            out = list(ex.map(lambda fd: web_one(fd, rows, rootcause), fds))
        # replays that did not crash while sharing the CPU are re-checked alone
        for i, f in enumerate(out):
            if not f["reproduced"] or (f["rc_id"] and not f["minimized"]) or f["auth_test"] == "crash-only":
                out[i] = web_one(fds[i], rows, rootcause)
    else:
        out = [web_one(fd, rows, rootcause) for fd in fds]
    # one finding per bug: triage groups that rctriage traced to the same root cause, with the same shipped PoC
    # request (endpoint + parameter), are one bug; keep the first (smallest PoC), add up the crash files.
    seen, uniq = {}, []
    for f in out:
        k = (f["rc_id"], f["endpoint"], f["param"], f["cwe"]) if f["rc_id"] else None
        if k and k in seen:
            keep = seen[k]
            keep["merged_ids"] = keep.get("merged_ids", []) + [os.path.basename(f["draft_dir"]).split("_", 1)[0]]
            keep["merged_n"] = keep.get("merged_n", 0) + int((f["draft"].get("crashes merged", "1").split(" ")[0]) or 1)
            if len(f["poc"]) < len(keep["poc"]) and f["reproduced"]:
                for x in ("poc", "crash", "minimized"):
                    keep[x] = f[x]
            continue
        if k:
            seen[k] = f
        uniq.append(f)
    return uniq


# ------------------------------------------------------------------ non-network
NN_CWE = {139: ("CWE-119", "memory corruption: improper restriction of operations within the bounds of a memory buffer (SIGSEGV)"),
          134: ("CWE-617", "abort() / failed assertion (SIGABRT), possible heap corruption detected by libc"),
          132: ("CWE-119", "illegal instruction after control-flow corruption (SIGILL)"),
          135: ("CWE-119", "bus error (SIGBUS)")}
NN_REACH = {"unmkpkg": "unmkpkg parses a firmware package. A crafted package reaches it through a firmware upgrade (admin upload "
                        "or update path), so the attacker needs the ability to supply an update file; no network service of the "
                        "device parses it directly. Not reachable from the open network without that step.",
            "ntfs": "chkntfs checks the NTFS file system of a USB stick. A crafted stick reaches it when it is plugged into the "
                    "device (physical access). Not reachable from the network."}
NN_TARGET = {"unmkpkg": "unmkpkg (firmware package unpacker)", "ntfs": "chkntfs (USB NTFS checker)"}


def _registry_texts():
    for aid, a in REGISTRY.items():
        if aid in NN_TARGET:
            continue
        NN_TARGET[aid] = a["label"]
        callers = ""
        d = "8_netsvc" if a.get("category") == "network-service" else "8_nonnet"
        try:
            lines = open(os.path.join(WORK, d, aid, "reach.txt"), encoding="utf-8").read().splitlines()
            lines = lines[:next((i for i, l in enumerate(lines) if l.startswith("model ")), len(lines))]
            refs = [l.strip() for l in lines if l.startswith("  ")]
            callers = (f" Files of the image that reference it ({len(refs)}{'+' if len(refs) >= 50 else ''}, "
                       f"{d}/{aid}/reach.txt): {', '.join(refs[:8])}{' ...' if len(refs) > 8 else ''}."
                       if refs else " No file of the image references it by name.")
        except OSError:
            pass
        NN_REACH[aid] = a.get("reach", "") + callers


def _local_adapter(adapter):
    a = REGISTRY.get(adapter)
    return a if a and a.get("backend") == "afl-qemu-arch" else None
# rctriage realistic config model (MODEL_REAL=1: request parameters no longer copied into the config store, values
# cut to the real SetValue limit), counted only when the same root-cause key results
REALISTIC_TXT = {"yes": "same root cause also under the realistic config model (no harness copy of request parameters into the config store; real value limits)",
                 "no": "the same root cause does NOT result under the realistic config model: on the router the value must first be stored by a setter (possible harness side effect)",
                 "untested": "not tested (no rctriage root cause linked)",
                 "n/a": "not applicable (not a web finding)"}


def nn_cmd(adapter, rootfs, target_rel, workdir, data_name):
    tgt = os.path.join(rootfs, target_rel)
    la = _local_adapter(adapter)
    if la:
        args = [x.replace("@@", data_name) for x in la["target_args"]]
        return [QEMU, "-L", rootfs, tgt] + args
    if adapter == "unmkpkg":
        return [QEMU, "-L", rootfs, tgt, "-u", data_name, "x"]
    return [QEMU, "-L", rootfs, tgt, data_name]


def ns_run(adapter, rootfs, data, clean_env, trace=False):
    """One replay of a network-service input under plain QEMU with the network-input shim. Returns (rc, last trace
    lines, guest maps text)."""
    import tempfile
    adir, r = NETSVC[adapter]
    d = tempfile.mkdtemp(prefix="nsrep.")
    try:
        with open(os.path.join(d, "in"), "wb") as f:
            f.write(data)
        maps = os.path.join(d, "maps")
        cmd, genv = netsvc_replay.command(r, QEMU, rootfs, os.path.join(adir, "netin"),
                                          os.path.join(adir, "build", r.get("shim", "")), trace=trace)
        env = {"PATH": "/usr/bin:/bin"} if clean_env else dict(os.environ)
        env.update(genv)
        env["NETIN_MAPS"] = maps
        last = collections.deque(maxlen=4)
        with open(os.path.join(d, "in"), "rb") as stdin:
            p = subprocess.Popen(cmd, cwd=d, env=env, stdin=stdin, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.PIPE if trace else subprocess.DEVNULL)
            try:
                if trace:
                    for line in p.stderr:
                        last.append(line)
                p.wait(timeout=120 if trace else 30)
                rc = rc_norm(p.returncode)
            except subprocess.TimeoutExpired:
                p.kill()
                rc = 124
        mtext = read(maps) if os.path.isfile(maps) else ""
        return rc, list(last), mtext
    finally:
        shutil.rmtree(d, ignore_errors=True)


def nn_run(adapter, rootfs, target_rel, data, clean_env, trace=False):
    if adapter in NETSVC:
        rc, last, _maps = ns_run(adapter, rootfs, data, clean_env, trace)
        return rc, last
    import tempfile
    d = tempfile.mkdtemp(prefix="nnrep.")
    try:
        os.makedirs(os.path.join(d, "x"), exist_ok=True)
        with open(os.path.join(d, "in"), "wb") as f:
            f.write(data)
        cmd = nn_cmd(adapter, rootfs, target_rel, d, "in")
        if trace:
            cmd = cmd[:1] + ["-d", "exec,nochain", "-D", "/dev/stderr"] + cmd[1:]
        env = {"PATH": "/usr/bin:/bin"} if clean_env else dict(os.environ)
        last = collections.deque(maxlen=4)
        la = _local_adapter(adapter)
        stdin = open(os.path.join(d, "in"), "rb") if la and la["input_mode"] == "stdin" else subprocess.DEVNULL
        try:
            p = subprocess.Popen(cmd, cwd=d, env=env, stdin=stdin, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.PIPE if trace else subprocess.DEVNULL)
            if trace:
                for line in p.stderr:
                    last.append(line)
            p.wait(timeout=120 if trace else 20)
            return rc_norm(p.returncode), list(last)
        except subprocess.TimeoutExpired:
            p.kill()
            return 124, list(last)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def last_pc(adapter, rootfs, tgt_rel, data, clean_env):
    rc, tail = nn_run(adapter, rootfs, tgt_rel, data, clean_env, trace=True)
    for line in reversed(tail):
        m = re.search(rb"Trace \d+: 0x[0-9a-f]+ \[[0-9a-f]+/([0-9a-f]+)/", line)
        if m:
            return rc, int(m.group(1), 16)
    return rc, None


def reduce_to_seed(adapter, rootfs, tgt_rel, data, clean_env, rc, pc, seeds, budget_s):
    """The fuzzer's crash input is a seed with some hunks of bytes changed. Put hunks back one at a time while the
    crash stays the same (same signal, same last executed block): what is left is the smallest change to a seed that
    still crashes. Returns (poc, seed name, changed bytes before, changed bytes after) or None."""
    import time
    best = None
    for name, sd in seeds:
        if len(sd) == len(data):
            diff = sum(1 for a, b in zip(sd, data) if a != b)
            if best is None or diff < best[2]:
                best = (name, sd, diff)
    if not best or best[2] == 0:
        return None
    name, sd, d0 = best
    # hunks = runs of changed bytes (gaps of up to 8 equal bytes are bridged)
    hunks, i, n = [], 0, len(data)
    idx = [k for k in range(n) if sd[k] != data[k]]
    for k in idx:
        if hunks and k - hunks[-1][1] <= 8:
            hunks[-1][1] = k + 1
        else:
            hunks.append([k, k + 1])
    cur = bytearray(data)
    t0 = time.time()
    for lo, hi in sorted(hunks, key=lambda h: h[0] - h[1]):             # biggest hunks first
        if time.time() - t0 > budget_s:
            break
        trial = bytearray(cur)
        trial[lo:hi] = sd[lo:hi]
        r1, p1 = last_pc(adapter, rootfs, tgt_rel, bytes(trial), clean_env)
        if r1 == rc and p1 == pc:
            cur = trial
    changes = [(k, sd[k], cur[k]) for k in range(len(cur)) if sd[k] != cur[k]]
    return bytes(cur), name, d0, len(changes), changes


def _elf_base_and_syms(binary):
    """(lowest PT_LOAD vaddr, [(addr, name)] of FUNC symbols from .symtab/.dynsym) with the vendored pyelftools."""
    sys.path.insert(0, os.path.join(CODE, "engine", "static_analysis", "_pylibs"))
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile
    try:
        with open(binary, "rb") as fh:
            e = ELFFile(fh)
            base = min((seg["p_vaddr"] for seg in e.iter_segments() if seg["p_type"] == "PT_LOAD"), default=0)
            syms = []
            for sec in (e.get_section_by_name(".symtab"), e.get_section_by_name(".dynsym")):
                if sec is None:
                    continue
                for sym in sec.iter_symbols():
                    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] and sym.name:
                        syms.append((sym["st_value"] & ~1, sym.name))
            return base, sorted(set(syms))
    except (OSError, ELFError) as exc:      # a symbol name is optional; the PC is always reported
        print(f"note: no ELF symbols for {binary}: {exc}", file=sys.stderr)
        return 0, []


def _in_target(binary, pc):
    """Is pc inside the target ELF's own code? ARM keeps the submission's rule (below 0x40000000: the static ARM targets
    and their layout under qemu-arm). Other families map shared libraries below 0x40000000 too (qemu-mips: ~0x2b...),
    so there the PT_LOAD ranges of the (non-PIE) target ELF decide."""
    if not pc:
        return False
    if ARCH_FAMILY == "arm32le":
        return pc < 0x40000000
    sys.path.insert(0, os.path.join(CODE, "engine", "static_analysis", "_pylibs"))
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile
    try:
        with open(binary, "rb") as fh:
            return any(seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= pc < seg["p_vaddr"] + seg["p_memsz"]
                       for seg in ELFFile(fh).iter_segments())
    except (OSError, ELFError):
        return False


def symbolize(binary, pc):
    if ARCH_FAMILY != "arm32le":
        best = None
        for a, name in _elf_base_and_syms(binary)[1]:
            if a <= pc:
                best = (name, pc - a)
            else:
                break
        return f"{best[0]}+0x{best[1]:x}" if best else ""
    try:
        nm = subprocess.run(["arm-linux-gnueabi-nm", "-n", "--defined-only", binary], capture_output=True, text=True).stdout
    except OSError:
        return ""
    best = None
    for line in nm.splitlines():
        f = line.split()
        if len(f) == 3 and f[1] in "tTwW":
            a = int(f[0], 16)
            if a <= pc:
                best = (f[2], pc - a)
            else:
                break
    return f"{best[0]}+0x{best[1]:x}" if best else ""


def ns_symbol(rootfs, mod):
    """Nearest exported function at or below a module offset (stripped modules: dynamic symbols only). The code
    may belong to a non-exported function placed after that export, hence 'after export'."""
    path, off = mod
    sys.path.insert(0, os.path.join(CODE, "harness", "architecture"))
    try:
        from dynsyms import read_dynsyms
        d = read_dynsyms(os.path.join(rootfs, path.lstrip("/")))
    except Exception:          # a symbol name is optional; the module + offset is always reported
        return ""
    addr, best = d["load_base"] + off, None
    for a, name in d["func_exports"]:
        if a <= addr:
            best = (name, addr - a)
        else:
            break
    return f"after export {best[0]}+0x{best[1]:x}" if best else ""


def nn_findings():
    out = []
    rootfs = os.path.join(WORK, "0_unpack", "rootfs")
    adirs = [(adir, kind) for d, kind in NN_DIRS for adir in sorted(glob.glob(os.path.join(WORK, d, "*")))]
    for adir, kind in adirs:
        if not os.path.isdir(adir):
            continue
        adapter = os.path.basename(adir)
        if kind == "netsvc":
            r = netsvc_replay.load(adir)
            if r is None:
                continue
            NETSVC[adapter] = (adir, r)
        tgt_rel = {"unmkpkg": "bin/unmkpkg", "ntfs": "bin/chkntfs"}.get(adapter)
        if tgt_rel is None and os.path.isfile(os.path.join(adir, "target.txt")):   # registry adapters (run_local.sh)
            tgt_rel = read(os.path.join(adir, "target.txt")).strip()
        if tgt_rel is None:
            continue
        for c in ("unmkpkg", "ntfs"):
            pass
        # target path as found by run.sh (nonnet.txt has no path): try the usual places
        if tgt_rel and not os.path.isfile(os.path.join(rootfs, tgt_rel)):
            for alt in ("sbin", "usr/bin", "usr/sbin"):
                p = os.path.join(alt, os.path.basename(tgt_rel))
                if os.path.isfile(os.path.join(rootfs, p)):
                    tgt_rel = p
        mode = "baseline" if os.path.isdir(os.path.join(adir, "baseline")) else "ours"
        crashes = sorted(glob.glob(os.path.join(adir, "crashes", "id:*")))
        groups = collections.OrderedDict()
        unrep = 0
        for cf in crashes:
            data = read(cf, "rb")
            res = None
            for clean_env in (True, False):
                a1, _ = nn_run(adapter, rootfs, tgt_rel, data, clean_env)
                a2, _ = nn_run(adapter, rootfs, tgt_rel, data, clean_env)
                if a1 == a2 and a1 in NN_CWE:
                    res = (clean_env, a1)
                    break
            if not res:
                unrep += 1
                continue
            clean_env, rc = res
            if adapter in NETSVC:
                _, tail, mtext = ns_run(adapter, rootfs, data, clean_env, trace=True)
            else:
                _, tail = nn_run(adapter, rootfs, tgt_rel, data, clean_env, trace=True)
                mtext = ""
            pc = None
            for line in reversed(tail):
                m = re.search(rb"Trace \d+: 0x[0-9a-f]+ \[[0-9a-f]+/([0-9a-f]+)/", line)
                if m:
                    pc = int(m.group(1), 16)
                    break
            mod = netsvc_replay.module_of(netsvc_replay.parse_maps(mtext, rootfs), pc) if (mtext and pc) else None
            key = (rc, mod if mod else pc)        # netsvc: group by module + offset (the PIE base may differ)
            g = groups.setdefault(key, dict(files=[], clean=clean_env, rc=rc, pc=pc, mod=mod))
            g["files"].append((cf, data))
        binary = os.path.join(rootfs, tgt_rel)
        seeds = []
        for sp in sorted(glob.glob(os.path.join(adir, "seeds", "*")) + glob.glob(os.path.join(CODE, "engine", "non_network", "unmkpkg", "seeds", "*"))):
            if os.path.isfile(sp):
                seeds.append((os.path.basename(sp), read(sp, "rb")))
        for (rc, _k), g in groups.items():
            pc = g["pc"]
            cf, data = min(g["files"], key=lambda x: len(x[1]))
            if adapter in NETSVC:
                # module-relative: the shim recorded the guest maps (PIE targets and libraries load at a runtime base)
                mod = g.get("mod")
                inside = bool(mod) and mod[0] == "/" + tgt_rel.lstrip("/")
                sym = ns_symbol(rootfs, mod) if mod else ""
                where = (f"{os.path.basename(mod[0])}+0x{mod[1]:x}" + ("" if inside else f" (in {mod[0]}, not the target binary)")
                         if mod else (f"0x{pc:x} (no file-backed mapping: loader or anonymous memory)" if pc else "unknown"))
            else:
                inside = _in_target(binary, pc)
                sym = symbolize(binary, pc) if inside else ""
                base = 0x8000 if ARCH_FAMILY == "arm32le" else _elf_base_and_syms(binary)[0]
                where = (f"{os.path.basename(binary)}+0x{pc - base:x}" if inside else
                         (f"libc/loader address 0x{pc:x}" if pc and ARCH_FAMILY == "arm32le" else
                          (f"0x{pc:x}, outside {os.path.basename(binary)} (shared library or loader; not resolved)"
                           if pc else "unknown")))
            cwe, ctype = NN_CWE[rc]
            ctime = re.search(r"time:(\d+)", os.path.basename(cf))
            poc, how, diff_txt = data, "", ""
            red = reduce_to_seed(adapter, rootfs, tgt_rel, data, g["clean"], rc, pc, seeds, int(os.environ.get("FINALIZE_SECS", "180")))
            if red:
                poc, sname, d0, d1, changes = red
                how = f"{d1} byte(s) differ from seed {sname} (the saved crash input differed in {d0}); list in extra/poc_vs_seed.txt"
                diff_txt = f"seed: {sname} (in engine/non_network/.../seeds, sha256 in seeds.sha256)\nbytes changed: {d1}\noffset old new\n" + \
                    "".join(f"0x{k:x} 0x{a:02x} 0x{b:02x}\n" for k, a, b in changes[:200]) + ("... (list cut at 200)\n" if len(changes) > 200 else "")
            mod = g.get("mod") if adapter in NETSVC else None
            out.append(dict(kind=kind, adapter=adapter, target_rel=tgt_rel, crash=data, poc=poc, minimized=bool(how), how=how,
                            reproduced=True, cwe=cwe, ctype=ctype, pc=pc, sym=sym, where_pc=where, rc=rc, pc_in_target=inside,
                            clean_env=g["clean"], n=len(g["files"]), diff_txt=diff_txt, mode=mode, first_time=int(ctime.group(1)) / 1000 if ctime else None,
                            known=False, prior=f"no match among {len(PRIOR)} documented issues of this firmware family "
                                                f"(none of them concerns {adapter}; triage/reporting/prior_art.tsv)",
                            auth=(REGISTRY.get(adapter, {}).get("auth") or "n/a") if kind == "netsvc" else "n/a",
                            where=clean(adapter + "_" + (f"{os.path.basename(mod[0])}{mod[1]:x}" if mod else
                                                         (f"pc{pc:x}" if pc else "nopc")), 40)))
        if unrep:
            out.append(dict(kind="note", text=f"{adapter}: {unrep} saved crash file(s) did not crash again under plain {QEMU_NAME} "
                                              f"(they depend on the AFL++ runtime); not reported as findings"))
    return out


def repro_ns(f, name):
    """repro.sh of a network-service finding: the shim and the model files are copied into extra/netin/."""
    a = f["adapter"]
    adir, r = NETSVC[a]
    d = os.path.join(OUT, "findings", name, "extra", "netin")
    os.makedirs(d, exist_ok=True)
    shutil.copytree(os.path.join(adir, "netin"), os.path.join(d, "model"), dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("seeds"))
    shutil.copy(os.path.join(adir, "build", r["shim"]), os.path.join(d, r["shim"]))
    shutil.copy(os.path.join(adir, "replay.json"), os.path.join(d, "replay.json"))
    vars_ = {"{ROOTFS}": "$R", "{NETIN}": "$X/model", "{SHIM}": "$X/" + r["shim"]}
    w = lambda v: netsvc_replay.sh_word(v, vars_)
    envp = "env -i PATH=/usr/bin:/bin " if f["clean_env"] else "env "
    envs = " ".join(w(f"{k}={v}") for k, v in sorted(r.get("env", {}).items()))
    pre = w("LD_PRELOAD=" + ":".join(r.get("preload", [])))
    args = " ".join(w(x) for x in r.get("args", []))
    qn = os.path.basename(QEMU)
    return f"""#!/usr/bin/env bash
# Replays poc.raw against the firmware's own {NN_TARGET[a]} under {QEMU_NAME} (user-mode emulation), fed through the
# network-input shim (extra/netin/{r['shim']}, source harness/netin/netin.c) with the run's model (extra/netin/model/).
# Prints REPRODUCED when it crashes (exit code {f['rc']} = signal {f['rc'] - 128}). Works inside the image; from a host
# it starts the image itself (no network): ./repro.sh
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/../.." && pwd)
if [ -z "${{IN_IMAGE:-}}" ]; then
  exec docker run --rm -i --network none --user "$(id -u):$(id -g)" -e IN_IMAGE=1 -e HOME=/tmp \\
    -v "$out":/r:ro --entrypoint bash "${{FUZZBOX_IMAGE:-{A.image}}}" "/r/findings/$(basename "$here")/repro.sh"
fi
R="$out/work/0_unpack/rootfs"
X="$here/extra/netin"
w=$(mktemp -d); cd "$w"; cp "$here/poc.raw" in
{envp}{envs} timeout 30 {qn} -L "$R" -E {pre} "$R/{r['target'].lstrip('/')}" {args} < in > /dev/null 2>&1
rc=$?
cd /; rm -rf "$w"
echo "exit code: $rc"
if [ "$rc" -eq {f['rc']} ]; then echo "REPRODUCED (signal {f['rc'] - 128})"; exit 0; fi
echo "NOT reproduced"; exit 1
"""


def repro_nn(f, name):
    a = f["adapter"]
    if a in NETSVC:
        return repro_ns(f, name)
    tgt = f["target_rel"]
    envp = "env -i PATH=/usr/bin:/bin " if f["clean_env"] else ""
    la = _local_adapter(a)
    qn = os.path.basename(QEMU)
    if la:
        args = " ".join(shlex.quote(x.replace("@@", "in")) for x in la["target_args"])
        runline = f'{envp}timeout 20 {qn} -L "$R" "$R/{tgt}" {args}' + (" < in" if la["input_mode"] == "stdin" else "")
        cp = 'cp "$here/poc.raw" in'
    elif a == "unmkpkg":
        runline = f'{envp}timeout 20 qemu-arm-static -L "$R" "$R/{tgt}" -u in x'
        cp = 'cp "$here/poc.raw" in'
    else:
        runline = f'{envp}timeout 20 qemu-arm-static -L "$R" "$R/{tgt}" in'
        cp = 'cp "$here/poc.raw" in'
    return f"""#!/usr/bin/env bash
# Replays poc.raw against the firmware's own {NN_TARGET[a]} under {QEMU_NAME} (user-mode emulation), in a scratch folder.
# Prints REPRODUCED when it crashes (exit code {f['rc']} = signal {f['rc'] - 128}). Works inside the image; from a host it starts
# the image itself (no network): ./repro.sh
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/../.." && pwd)
if [ -z "${{IN_IMAGE:-}}" ]; then
  exec docker run --rm -i --network none --user "$(id -u):$(id -g)" -e IN_IMAGE=1 -e HOME=/tmp \\
    -v "$out":/r:ro --entrypoint bash "${{UNIFIRM_IMAGE:-{A.image}}}" "/r/findings/$(basename "$here")/repro.sh"
fi
R="$out/work/0_unpack/rootfs"
w=$(mktemp -d); cd "$w"; mkdir x; {cp}
{runline} > /dev/null 2>&1
rc=$?
cd /; rm -rf "$w"
echo "exit code: $rc"
if [ "$rc" -eq {f['rc']} ]; then echo "REPRODUCED (signal {f['rc'] - 128})"; exit 0; fi
echo "NOT reproduced"; exit 1
"""


# ------------------------------------------------------------------ write findings
def target_label(f):
    if f["kind"] == "web":
        return f"web server {RENV.get('TARGET', '')} of {FW_NAME}"
    return f"{NN_TARGET[f['adapter']]} of {FW_NAME}"


def write_findings(fs):
    shutil.rmtree(os.path.join(OUT, "findings"), ignore_errors=True)
    os.makedirs(os.path.join(OUT, "findings"), exist_ok=True)
    # order: new + pre-auth, new + post-auth / physical, known
    def rank(f):
        return (1 if f["known"] else 0, 0 if f["auth"] == "pre" else 1, f["kind"] != "web")
    fs.sort(key=rank)
    rows = []
    for i, f in enumerate(fs, 1):
        fid = f"F{i:02d}"
        tag = "web" if f["kind"] == "web" else f["adapter"]
        name = f"{fid}_{tag}_{f['where']}"
        d = os.path.join(OUT, "findings", name)
        os.makedirs(os.path.join(d, "extra"), exist_ok=True)
        open(os.path.join(d, "poc.raw"), "wb").write(f["poc"])
        open(os.path.join(d, "crash_input.raw"), "wb").write(f["crash"])
        if f["kind"] == "web":
            repro = repro_web(name)
            draft = f["draft"]
            for e in ("report.md", "finding.json", "reach.json", "csaf.json", "csaf.validation.json"):
                if os.path.isfile(os.path.join(f["draft_dir"], e)):
                    shutil.copy(os.path.join(f["draft_dir"], e), os.path.join(d, "extra", e))
            if f["rc_id"]:
                for e in ("report.md", "finding.json"):
                    src = os.path.join(WORK, "7_rootcause", "findings", f["rc_id"], e)
                    if os.path.isfile(src):
                        shutil.copy(src, os.path.join(d, "extra", "rootcause_" + e))
            affected = (f"httpd, function {f['handler']} ({f['loc']}), sink {f['sink']}" if f["handler"] else
                        (f"httpd, {f['row'].get('reach_path') or 'see extra/reach.json'}"))
            what = f"{f.get('method') or f['row'].get('method', '')} {f['endpoint']}, parameter {f['param']}"
            crash_type = draft.get("crash type", "SIGSEGV")
            same = f.get("auth_test") == "same-root-cause"
            reach = (f"Any client that can reach the router's web server (LAN side, port 80) can send this HTTP request. "
                     + (("No login is needed: without the session cookie and without any login the PoC still gives the "
                         "same root cause (handler, sink, input, CWE) (PRE-AUTH). " if same else
                         "No login is needed: the PoC crashes the server without the session cookie and without any "
                         "login (PRE-AUTH; crash-only test, root cause not compared). ")
                        if f["auth"] == "pre" else
                        ("A valid login is needed: without the session cookie and without any login the same root "
                         "cause does not result (POST-AUTH). " if same else
                         "A valid login is needed: the PoC does not crash the server without the session cookie (POST-AUTH). ")))
            found_by = engine_of(draft.get("found by", "?"))
            notes = ["stored by: " + draft.get("stored by", "-")] if draft.get("stored by", "-") != "-" else []
            n_merged = str(int(draft.get("crashes merged", "").split(" ")[0] or 1) + f.get("merged_n", 0))
            if f.get("merged_ids"):
                notes.append("same root cause as triage groups " + ", ".join(f["merged_ids"]) + " (merged into this finding)")
            cwe = f["cwe"]; cwe_name = CWE_NAME.get(cwe, draft.get("classification", ""))
        else:
            repro = repro_nn(f, name)
            what = (f"{NN_TARGET[f['adapter']]}, network input ({REGISTRY.get(f['adapter'], {}).get('protocol', '?')}, "
                    f"delivered by the network-input shim)" if f["kind"] == "netsvc" else f"{NN_TARGET[f['adapter']]}, input file")
            affected = (f"{os.path.basename(f['target_rel'])}, {f['sym'] or f['where_pc']} (last executed block before the crash"
                        f"{', stripped binary: no symbol' if not f['sym'] and (ARCH_FAMILY == 'arm32le' or f.get('pc_in_target', True)) else ''})")
            crash_type = f["ctype"]
            reach = NN_REACH[f["adapter"]] + " "
            found_by = f["mode"]
            notes = [f"replay environment: {'clean (env -i)' if f['clean_env'] else 'inherited (crash depends on the environment size)'}"]
            if f["kind"] == "netsvc":
                notes.append("CWE from the crash signal only (pipeline-assigned); no root-cause analysis on MIPS "
                             "(triage/root_cause is ARM-only)")
                notes.append(f"exposure: {REGISTRY.get(f['adapter'], {}).get('exposure', '?')}; category: network-service "
                             f"(8_netsvc/{f['adapter']})")
            n_merged = str(f["n"])
            cwe = f["cwe"]; cwe_name = CWE_NAME.get(cwe, cwe)
        if f.get("diff_txt"):
            open(os.path.join(d, "extra", "poc_vs_seed.txt"), "w").write(f["diff_txt"])
        open(os.path.join(d, "repro.sh"), "w").write(repro)
        os.chmod(os.path.join(d, "repro.sh"), 0o755)
        auth_txt = {"pre": "pre-auth", "post": "post-auth", "n/a": "not network-facing"}[f["auth"]]
        txt = f"""id:               {fid}
target:           {target_label(f)}
input:            {what}
classification:   {cwe} ({cwe_name})
crash type:       {crash_type}
affected:         {affected}
poc:              poc.raw, {len(f['poc'])} bytes ({f['how'] if f.get('how') else ('minimized from ' + str(len(f['crash'])) + ' bytes' if f['minimized'] else 'not reduced further')}); crash_input.raw = the input the fuzzer saved
reproduce:        ./repro.sh   (prints REPRODUCED; deterministic: replayed twice, same result: {'yes' if f['reproduced'] else 'NO'})
reachability:     {reach}Authentication: {auth_txt}.
realistic config: {REALISTIC_TXT.get(f.get('realistic', 'n/a'), REALISTIC_TXT['n/a'])}
prior art:       {f['prior']}
found by:         {found_by}
crashes merged:   {n_merged} saved crash file(s) with the same root cause
{chr(10).join('note:             ' + n for n in notes)}
"""
        open(os.path.join(d, "finding.txt"), "w").write(txt.rstrip() + "\n")
        rows.append(dict(id=fid, target=tag, cwe=cwe, input=what, auth=f["auth"],
                         auth_test=f.get("auth_test", "n/a"), realistic_config=f.get("realistic", "n/a"),
                         prior_art="known" if f["known"] else "none",
                         poc_bytes=len(f["poc"]), crash_bytes=len(f["crash"]), minimized="yes" if f["minimized"] else "no",
                         reproduced="yes" if f["reproduced"] else "no", found_by=found_by, folder=name,
                         first_time=f.get("first_time", "")))
    with open(os.path.join(OUT, "findings.csv"), "w", newline="", encoding="utf-8") as fh:
        cols = ["id", "target", "cwe", "input", "auth", "prior_art", "poc_bytes", "crash_bytes", "minimized", "reproduced",
                "found_by", "folder", "auth_test", "realistic_config"]    # new columns last: run.sh cuts field 3
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return rows


# ------------------------------------------------------------------ metrics
def campaign_rows(findings_rows):
    rows = []
    cols = ["target", "mode", "instances", "run_time_s", "execs_done", "execs_per_sec", "edges_found", "corpus_count",
            "saved_crashes", "findings", "first_crash_s", "edges_per_cpu_s", "findings_per_core_hour"]
    camps = []
    for mode, d in (("baseline", "4_baseline"), ("ours", "5_dispatch")):
        p = os.path.join(WORK, d)
        if glob.glob(os.path.join(p, "*", "fuzzer_stats")):
            camps.append(("web", mode, sorted(glob.glob(os.path.join(p, "*", ""))), "web"))
    for adir in sorted(glob.glob(os.path.join(WORK, "8_nonnet", "*")) + glob.glob(os.path.join(WORK, "8_netsvc", "*"))):
        a = os.path.basename(adir)
        for mdir, mode in (("mixed", "ours"), ("baseline", "baseline")):
            p = os.path.join(adir, mdir, "out", "default")
            if os.path.isfile(os.path.join(p, "fuzzer_stats")):
                camps.append((a, mode, [p + "/"], a))
    for target, mode, insts, tag in camps:
        st = [stats(os.path.join(i, "fuzzer_stats")) for i in insts if os.path.isfile(os.path.join(i, "fuzzer_stats"))]
        if not st:
            continue
        n = len(st)
        rt = max(float(s.get("run_time", 0)) for s in st)
        ex = sum(int(s.get("execs_done", 0)) for s in st)
        eps = sum(float(s.get("execs_per_sec", 0)) for s in st)
        ed = max(int(s.get("edges_found", 0)) for s in st)
        cc = max(int(s.get("corpus_count", 0)) for s in st)
        cr = sum(int(s.get("saved_crashes", 0)) for s in st)
        times = []
        for i in insts:
            for cf in glob.glob(os.path.join(i, "crashes", "id:*")):
                m = re.search(r"time:(\d+)", os.path.basename(cf))
                if m:
                    times.append(int(m.group(1)) / 1000.0)
        nf = sum(1 for r in findings_rows if r["target"] == tag and (r["found_by"] == mode or r["found_by"] == "both"))
        cpu = rt * n
        rows.append(dict(target=target, mode=mode, instances=n, run_time_s=int(rt), execs_done=ex, execs_per_sec=f"{eps:.2f}",
                         edges_found=ed, corpus_count=cc, saved_crashes=cr, findings=nf,
                         first_crash_s=f"{min(times):.1f}" if times else "-",
                         edges_per_cpu_s=f"{ed / cpu:.3f}" if cpu > 0 else "-",
                         findings_per_core_hour=f"{nf * 3600 / cpu:.2f}" if cpu > 0 else "-"))
        for i in insts:
            pd = os.path.join(i, "plot_data")
            if os.path.isfile(pd):
                shutil.copy(pd, os.path.join(MET, f"coverage_{target}_{mode}_{os.path.basename(os.path.normpath(i))}.csv"))
    with open(os.path.join(MET, "engine.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    return rows


def main():
    _registry_texts()
    for old in glob.glob(os.path.join(MET, "coverage_*.csv")):
        os.remove(old)
    fs = web_findings() + [f for f in nn_findings()]
    notes = [f["text"] for f in fs if f["kind"] == "note"]
    fs = [f for f in fs if f["kind"] != "note"]
    rows = write_findings(fs)
    campaign_rows(rows)
    shutil.rmtree(os.path.join(OUT, "rootcause"), ignore_errors=True)
    rc = os.path.join(WORK, "7_rootcause")
    if os.path.isfile(os.path.join(rc, "summary.md")):
        os.makedirs(os.path.join(OUT, "rootcause"), exist_ok=True)
        shutil.copy(os.path.join(rc, "summary.md"), os.path.join(OUT, "rootcause", "summary.md"))
    new_pre = sum(1 for r in rows if r["prior_art"] == "none" and r["auth"] in ("pre", "n/a"))
    nsv = {a for a, x in REGISTRY.items() if x.get("category") == "network-service"}
    ns_txt = (f"{sum(1 for r in rows if r['target'] in nsv)} network-service, "
              if os.path.isdir(os.path.join(WORK, "8_netsvc")) else "")          # (ARM runs: line as before)
    print(f"findings: {len(rows)} ({sum(1 for r in rows if r['target'] == 'web')} web, "
          f"{ns_txt}"
          f"{sum(1 for r in rows if r['target'] != 'web' and r['target'] not in nsv)} non-network); no prior-art match: "
          f"{sum(1 for r in rows if r['prior_art'] == 'none')}; pre-auth/non-network: {new_pre}; "
          f"all reproduced: {all(r['reproduced'] == 'yes' for r in rows)}")
    for n in notes:
        print("note:", n)


main()
