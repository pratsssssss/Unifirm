#!/usr/bin/env python3
"""
UNIFIRM crash triage / dedup — turns a raw AFL crashes/ dir into a small,
classified, reproducibility-checked findings list (for C6: evidence over crashes).

Two bug families are produced by the UNIFIRM harness+mutator:
  A  command injection  (CWE-78) : a shell metachar reached a command sink; the
                                    harness cmd-oracle (harness.c:inj_check) SIGSEGVs.
                                    Disappears when HARNESS_NO_CMD_ORACLE=1.
  B  stack buffer overflow (CWE-121): an over-long param value smashed a real httpd
                                    stack buffer via the unbounded GetValue copy; the
                                    guest PC becomes attacker 'A's (0x41414140). Still
                                    SIGSEGVs with the cmd-oracle off.

Dedup key = (family, endpoint, attack_param). One minimal representative per group is
confirmed live (reproduced 2x, re-run with the oracle off to split A vs B, and traced
with segloc.so to record the faulting PC). Scales to thousands of crashes because the
expensive live checks run once per group, not once per crash.

Usage:
  python3 triage_crashes.py OUTDIR [OUTDIR...]
Env (defaults match env.sh / this tree):
  ROOTFS HARNESS_PRELOAD GRAD_SO GUEST_LIBDL QEMU SEGLOC FINDINGS_DIR TARGET
Everything runs offline against the local rehost; no network, no external deps.
"""
import os, sys, glob, subprocess, urllib.parse, collections, shutil, re, tempfile, concurrent.futures

ROOT    = os.path.dirname(os.path.abspath(__file__))
PROJ    = os.path.dirname(os.path.dirname(ROOT))  # project root (this file is harness/web_harness/)
ROOTFS  = os.environ.get("ROOTFS",  os.path.join(PROJ, "rootfs"))
HARN    = os.environ.get("HARNESS_PRELOAD", os.path.join(ROOT, "libharness.so"))
GRAD    = os.environ.get("GRAD_SO", os.path.join(PROJ, "engine", "gradient_feedback", "libdispatch_grad.uclibc.so"))
LIBDL   = os.environ.get("GUEST_LIBDL", os.path.join(ROOTFS, "lib", "libdl.so.0"))
QEMU    = os.environ.get("QEMU", os.path.join(PROJ, "engine", "gradient_feedback", "toolchain", "root", "usr", "bin", "qemu-arm"))
SEGLOC  = os.environ.get("SEGLOC", "")          # optional ARM segloc.so to capture faulting PC
FINDINGS= os.environ.get("FINDINGS_DIR", os.path.join(PROJ, "findings"))
TARGET  = os.environ.get("TARGET", "/bin/httpd")  # web server inside ROOTFS (detect_target.py)
TBIN    = os.path.join(ROOTFS, TARGET.lstrip("/"))
TARGS   = os.environ.get("TARGET_ARGS", "").split()  # launch arguments (empty for GoAhead)
TIMEOUT = 8
TRIAGE_JOBS = max(1, int(os.environ.get("TRIAGE_JOBS", "1")))   # 1 = old behaviour (one group at a time)

def preload(*libs):
    return ":".join(x for x in libs if x)

def run(crash_path, oracle=True, seg=False):
    """Run one crash input through the rehost; return exit code (139 = SIGSEGV)."""
    pl = preload(LIBDL, SEGLOC if seg else "", HARN, GRAD)
    env = ["-E", "LD_PRELOAD=" + pl]
    if not oracle:
        env += ["-E", "HARNESS_NO_CMD_ORACLE=1"]
    cmd = [QEMU, "-L", ROOTFS] + env + [TBIN] + TARGS
    try:
        with open(crash_path, "rb") as f:
            p = subprocess.run(cmd, stdin=f, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=TIMEOUT)
        # subprocess returns -N when the child dies on signal N; normalize to the
        # shell convention 128+N so SIGSEGV == 139 (otherwise the == 139 checks fail).
        rc = p.returncode
        if rc < 0:
            rc = 128 - rc
        return rc, p.stderr
    except subprocess.TimeoutExpired:
        return 124, b""

def seg_pcs(crash_path):
    """Return (faulting_pc, caller_pc) via segloc.so. faulting_pc is the libc copy routine
    (shared across overflows); caller_pc is the first httpd-range return address on the
    stack = the real handler frame, the honest distinct-bug dedup key. '' if unavailable."""
    if not SEGLOC or not os.path.exists(SEGLOC):
        return "", ""
    _, err = run(crash_path, oracle=True, seg=True)
    fault = caller = ""
    for line in err.replace(b"\x00", b"").splitlines():
        if line.startswith(b"[SEGLOC] pc="):
            fault = line.split(b"=", 1)[1].decode(errors="replace")
        elif line.startswith(b"[SEGLOC] httpd_pc="):
            caller = line.split(b"=", 1)[1].decode(errors="replace")
    return fault, caller

def capture_module_map():
    """Build the PC->module table DYNAMICALLY from the live guest load map, instead of
    hardcoding this-binary ranges. The harness, under HARNESS_DUMPMAPS, dumps
    /proc/self/maps with the EXACT same LD_PRELOAD set used by the seg-run (libdl:segloc:
    harness:grad), so the captured module ranges match the faulting-PC addresses segloc
    reports. Portable to any sibling ARMv7 binary; also fixes drift (the old hardcoded
    ranges went stale as grad.so/libs grew). Returns sorted [(lo, hi, basename), ...]
    over executable segments."""
    fd, path = tempfile.mkstemp(prefix="triage_maps_"); os.close(fd)
    pl = preload(LIBDL, SEGLOC, HARN, GRAD)
    cmd = [QEMU, "-L", ROOTFS, "-E", "HARNESS_DUMPMAPS=" + path, "-E", "LD_PRELOAD=" + pl,
           TBIN] + TARGS
    try:
        subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=TIMEOUT)
    except Exception:
        pass
    mods = {}
    try:
        with open(path, errors="replace") as f:
            for line in f:
                m = re.match(r'([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+\S+\s+\S+\s+(.*)$', line)
                if not m:
                    continue
                lo, hi, perms, p = int(m.group(1), 16), int(m.group(2), 16), m.group(3), m.group(4).strip()
                if 'x' not in perms or not p or p.startswith('['):
                    continue
                name = os.path.basename(p)
                cur = mods.get(name)
                mods[name] = (min(cur[0], lo), max(cur[1], hi)) if cur else (lo, hi)
    finally:
        try: os.unlink(path)
        except OSError: pass
    return sorted(((lo, hi, n) for n, (lo, hi) in mods.items()), key=lambda x: x[0])

def parse_req(path):
    """Extract (method, endpoint, attack_param, payload_class) from a crash request."""
    try:
        raw = open(path, "rb").read().replace(b"\x00", b"")
    except OSError:
        return None
    txt = raw.decode("latin1")
    head, _, body = txt.partition("\r\n\r\n")
    line1 = head.split("\r\n", 1)[0]
    parts = line1.split()
    method = parts[0] if parts else "?"
    target = parts[1] if len(parts) > 1 else "?"
    # strip query string from the endpoint KEY (so GET ?a=..&b=.. variants group with
    # their endpoint), but fold the query params into the set we scan for the payload.
    ep, _, query = target.partition("?")
    scan = "&".join(x for x in (query, body) if x)
    if os.environ.get("TRIAGE_CGI"):
        # CGI mode (cgi adapter): cgibin picks its handler from the last path part only (/a/b.cgi == /b.cgi),
        # and cookies are request values too (HTTP_COOKIE)
        ep = "/" + (ep.rstrip("/").rsplit("/", 1)[-1] or "")
        for line in head.split("\r\n")[1:]:
            k, _, v = line.partition(":")
            if k.strip().lower() == "cookie":
                scan = "&".join(x for x in (scan, "&".join(c.strip() for c in v.split(";"))) if x)
    # choose the "attack param": decoded value that is long (>=48) or holds a shell metachar
    best, best_param, best_cls = -1, None, None
    SHELL = set("`;|&$")
    for kv in scan.split("&"):
        k, _, v = kv.partition("=")
        if not k:
            continue
        dv = urllib.parse.unquote(v)
        if any(c in SHELL for c in dv) or "\n" in dv:
            score = 10_000 + len(dv)
            cls = "shell"
        else:
            score = len(dv)
            cls = "long" if len(dv) >= 48 else "other"
        if score > best:
            best, best_param, best_cls = score, k, cls
    return method, ep, best_param, best_cls

def check_group(item):
    """Live checks for one (endpoint, param) group: same steps as before. Writes no files."""
    (ep, param), members = item
    # representative = smallest member that actually crashes (minimal + confirmed);
    # try up to 5 (smallest first) so a non-crashing GET variant doesn't sink the group.
    cands = sorted((m[0] for m in members), key=os.path.getsize)
    rep, rc1 = cands[0], 0
    for cand in cands[:5]:
        rc, _ = run(cand, oracle=True)
        if rc == 139:
            rep, rc1 = cand, 139
            break
        rep, rc1 = cand, rc
    rc2, _ = run(rep, oracle=True)
    rc_noor, _ = run(rep, oracle=False)
    if rc1 == 139 and rc2 == 139:
        repro = "yes"
    elif 139 in (rc1, rc2):
        repro = "flaky"
    else:
        repro = "no-crash"
    if repro == "no-crash":
        fam, cwe = "unconfirmed", "-"
    elif rc_noor == 139:
        fam, cwe = "B mem-overflow", "CWE-121"
    else:
        fam, cwe = "A cmd-injection", "CWE-78"
    pc, caller = seg_pcs(rep) if fam.startswith("B") else ("", "")
    return dict(ep=ep, param=param, n=len(members), rep=rep, repro=repro, fam=fam, cwe=cwe, pc=pc, caller=caller)

def main():
    outdirs = sys.argv[1:]
    if not outdirs:
        sys.exit(__doc__)
    for tool in (QEMU, TBIN):
        if not os.path.exists(tool):
            sys.exit(f"missing: {tool}")

    crashes = []
    for d in outdirs:
        crashes += glob.glob(os.path.join(d, "*", "crashes", "id:*"))
        crashes += glob.glob(os.path.join(d, "crashes", "id:*"))
    crashes = sorted(set(crashes))
    print(f"[triage] {len(crashes)} raw crash files across {len(outdirs)} dir(s)")

    # Phase 1 (static, fast): group by (endpoint, attack_param)
    groups = collections.defaultdict(list)
    for c in crashes:
        info = parse_req(c)
        if not info:
            continue
        _, ep, param, cls = info
        groups[(ep, param)].append((c, cls))
    print(f"[triage] {len(groups)} candidate groups by (endpoint, param)\n")

    # Phase 2 (live, 1 representative/group): classify family + reproducibility + PC
    os.makedirs(FINDINGS, exist_ok=True)
    items = sorted(groups.items(), key=lambda x: -len(x[1]))      # same order as before
    if TRIAGE_JOBS > 1:
        with concurrent.futures.ThreadPoolExecutor(TRIAGE_JOBS) as ex:
            results = list(ex.map(check_group, items))
        # a miss while many replays share the CPU is not evidence: re-check every group that was not "yes", alone
        for i, g in enumerate(results):
            if g["repro"] != "yes":
                results[i] = check_group(items[i])
    else:
        results = [check_group(it) for it in items]
    rows, n_repro, n_flaky = [], 0, 0
    for g in results:                                              # files written here, in order, one thread
        ep, param, rep, repro, fam, cwe, pc, caller = (g[k] for k in ("ep", "param", "rep", "repro", "fam", "cwe", "pc", "caller"))
        if repro == "yes":
            n_repro += 1
        elif repro == "flaky":
            n_flaky += 1
        pc_ctl = "PC-ctl" if pc.startswith("0x41414141") or pc.startswith("0x41414140") else pc
        rows.append((fam, cwe, ep, param, g["n"], repro, pc_ctl, caller))
        # write one artifact per confirmed finding
        if repro in ("yes", "flaky"):
            slug = (ep.strip("/").replace("/", "_") + "__" + (param or "none"))[:80]
            fd = os.path.join(FINDINGS, f"{fam.split()[0]}_{slug}")
            os.makedirs(fd, exist_ok=True)
            shutil.copy(rep, os.path.join(fd, "input.raw"))
            with open(os.path.join(fd, "repro.txt"), "w") as f:
                f.write(f"endpoint={ep}\nparam={param}\nfamily={fam}\ncwe={cwe}\n"
                        f"faulting_pc={pc or 'n/a'}\ncaller_pc={caller or 'n/a'}\ncrashes_in_group={g['n']}\n"
                        f"reproduce:\n  qemu-arm -L {ROOTFS} -E LD_PRELOAD={preload(LIBDL,HARN,GRAD)} "
                        f"{' '.join([TBIN] + TARGS)} < input.raw   # expect exit 139\n")

    # Report
    print(f"{'FAMILY':<16}{'CWE':<9}{'ENDPOINT':<34}{'PARAM':<22}{'#crn':>5} {'repro':<9}{'pc'}")
    print("-" * 110)
    for r in rows:
        print(f"{r[0]:<16}{r[1]:<9}{r[2]:<34}{r[3] or '-':<22}{r[4]:>5} {r[5]:<9}{r[6]}")
    fams = collections.Counter(r[0] for r in rows if r[5] in ("yes", "flaky"))
    print("\n[summary] endpoint-level groups:",
          ", ".join(f"{k}={v}" for k, v in fams.items()) or "none")
    print(f"[summary] groups: {len(rows)}  reproducible={n_repro}  flaky={n_flaky}")

    # Root-cause rollup: collapse Family-B overflows by faulting PC (the real crash
    # SITE), mapping each PC to its module. Many endpoints funnel into a few shared
    # sinks, so this is the honest distinct-bug count (not the endpoint count).
    modmap = capture_module_map()          # dynamic, portable PC->module table
    if modmap:
        print("[triage] module map (live guest load addresses): "
              + ", ".join(f"{n}@0x{lo:x}" for lo, hi, n in modmap
                          if n in (os.path.basename(TARGET),"libCfm.so","libcommon.so")) )
    def module_of(pc):
        try:
            v = int(pc, 16)
        except (ValueError, TypeError):
            return "?"
        for lo, hi, name in modmap:
            if lo <= v < hi:
                return name
        return "other-lib"
    # Dedup by CALLER pc (the httpd handler frame), not the shared libc faulting pc:
    # that is the true distinct-bug count (one key per vulnerable handler site).
    by_caller = collections.defaultdict(list)
    no_caller = 0
    for r in rows:
        if r[0].startswith("B") and r[5] in ("yes", "flaky"):
            caller = r[7] if len(r) > 7 else ""
            if caller:
                by_caller[caller].append(r[2])
            else:
                no_caller += 1
    n_b = len([r for r in rows if r[0].startswith('B') and r[5] == 'yes'])
    print(f"\n[root-cause] Family-B overflows: {n_b} endpoint-sites -> "
          f"{len(by_caller)} distinct HANDLER caller-PCs (true distinct bugs)"
          + (f"; {no_caller} unresolved" if no_caller else ""))
    for pc, eps in sorted(by_caller.items(), key=lambda x: -len(x[1])):
        ue = sorted(set(eps))
        print(f"   {pc}  [{module_of(pc):<9}]  {len(ue)} endpoint(s)  e.g. {ue[0]}")
    inj = sorted({r[2] for r in rows if r[0].startswith('A') and r[5]=='yes'})
    print(f"[root-cause] Family-A cmd-injection: {len(inj)} reachable endpoints: "
          + ", ".join(e.split('/')[-1] for e in inj[:12]))
    print(f"\n[summary] per-finding artifacts -> {FINDINGS}/")

if __name__ == "__main__":
    main()
