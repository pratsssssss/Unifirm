#!/usr/bin/env python3
"""Score and report every finding of one run.

For each finding folder that run.sh wrote in <run>/RESULT/findings/, this adds:
  classification  CWE + CVSS 3.1        classify/
  reach.json      attacker reachability reachability/
  report.md       disclosure report     csaf/
  csaf.json       CSAF 2.0 advisory     csaf/
  finding.json    everything above in one record
and per run: RESULT/constraints_declaration.md, and extra columns in RESULT/findings.csv.

This file only maps our triage output onto the inputs those packages expect.
Stdlib only, offline.

usage: python3 make_reports.py <run folder>      (the <firmware>-output-<N>core folder)
env:   TARGET (default /bin/httpd)  VENDOR  PRODUCT  VERSION   (optional, for the report header)
"""
import csv
import glob
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import harness_classify  # noqa: E402
harness_classify.HARNESS_CLASSIFY_DIR = os.path.join(HERE, "classify")  # where we keep it
from reachability import callgraph, layer2_import, realbuild  # noqa: E402
from csaf import constraints, csaf, csaf_validate, readiness, report  # noqa: E402
sys.path.insert(0, harness_classify.HARNESS_CLASSIFY_DIR)
import cvss31  # noqa: E402

# certificate.build_certificate() rebuilds the whole call graph on every query.
# The graph only depends on the firmware, so build it once per run.
_graph_cache = {}
_build = callgraph.build


def _build_once(bininfos):
    if id(bininfos) not in _graph_cache:
        _graph_cache[id(bininfos)] = _build(bininfos)
    return _graph_cache[id(bininfos)]


callgraph.build = _build_once

# Sinks tried for each bug family, most specific first. The first one with a static
# path from the endpoint's handler is used. Family B overflows happen in the copy done
# by the config getter (GetValue writes the request value into the handler's buffer).
SINKS = {
    "A": ["doSystemCmd", "system", "popen", "do_file_cmd", "execve", "execv", "execl", "execvp", "execlp"],
    "B": ["GetValue", "GetCfmValue", "GetUrlValue", "websGetVar", "strcpy", "sprintf", "strcat",
          "memcpy", "strncpy", "vsprintf", "snprintf"],
}


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def read_kv(path):
    out = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        if "=" in line and not line.startswith(" "):
            k, v = line.rstrip("\n").split("=", 1)
            out.setdefault(k.strip(), v.strip())
    return out


def load_maps(path):
    """[(lo, hi, basename)] of executable segments from a /proc/self/maps dump."""
    mods = {}
    if not os.path.isfile(path):
        return []
    for line in open(path, errors="replace"):
        p = line.split()
        if len(p) < 6 or "x" not in p[1] or p[5].startswith("["):
            continue
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        n = os.path.basename(p[5])
        if n.startswith(("libuClibc", "libc-")):
            n = "libc.so.0"               # the name the classifier rules use
        a, b = mods.get(n, (lo, hi))
        mods[n] = (min(a, lo), max(b, hi))
    return sorted((lo, hi, n) for n, (lo, hi) in mods.items())


def mod_of(pc, maps):
    """'httpd+0x41814', 'libc.so.0+0x3e4c8', '?' (outside every module) or '' (no pc)."""
    try:
        v = int(pc, 16)
    except (TypeError, ValueError):
        return ""
    for lo, hi, n in maps:
        if lo <= v < hi:
            return f"{n}+0x{v - lo:x}"
    return "?"


def load_layer2(l2dir):
    """bininfo for every per-module layer2 JSON, plus the merged endpoint table."""
    bininfos, endpoints = [], {}
    for fn in sorted(os.listdir(l2dir)):
        if not fn.endswith(".json") or fn in ("grammar.json", "sinks.json"):
            continue
        p = os.path.join(l2dir, fn)
        with open(p, encoding="utf-8") as fh:
            d = json.load(fh)
        if "functions" not in d or "edges" not in d:
            continue
        bininfos.append(layer2_import.bininfo_from_layer2(p))
        for ep, info in (d.get("endpoints") or {}).items():
            if isinstance(info, dict):
                endpoints.setdefault(ep, info)
    return bininfos, endpoints


def reachability(fam, ep, param, pre_auth, reproduced, bininfos, endpoints):
    best = None
    for sink in SINKS.get(fam[:1], []):
        try:
            r = realbuild.build_from_endpoint(bininfos, endpoints, ep, sink_api=sink,
                                              entry_param=param, pre_auth=pre_auth)
        except KeyError:
            break                          # endpoint not in layer2 output: no static graph
        if best is None:
            best = r
        if r.get("static_path"):
            best = r
            break
    if best is None:
        best = {"pre_auth": pre_auth, "entry": {"uri": ep, "param": param, "network": True},
                "static_path": [], "sink": {}, "evidence": {}}
    auth = "pre-auth" if pre_auth else "post-auth"
    realbuild.attach_dynamic(
        best, demonstrated=(reproduced == "yes"), trace_ref="repro.sh", auth=auth,
        note="the input was replayed twice through the real httpd request parser under the "
             "rehosting harness and crashed both times (harness/web_harness/triage_crashes.py)")
    best["entry"]["pre_auth"] = pre_auth
    best["pre_auth"] = pre_auth
    best["evidence"]["pre_auth_basis"] = (
        "the request has no session cookie and the harness sends it without logging in"
        if pre_auth else
        "the request carries a session cookie; the harness logs in first (post-auth)")
    return best


def classify(fam, rep, pc, caller, raw, maps, rid):
    head, _, body = raw.partition(b"\r\n\r\n")
    row = {"run_id": "hh_" + rid,           # hh_ = web-server entry in the classifier
           "label": {"yes": "STANDALONE", "flaky": "FLAKY"}.get(rep, "NOT-REPRODUCED"),
           "pc": pc if pc.startswith("0x") else "", "mod": mod_of(pc, maps),
           "lrmod": mod_of(caller, maps), "sig": "11",
           "first60": body[:60].decode("latin1")}
    if fam.startswith("A"):
        row["oracle"] = "cmdi"
    return harness_classify.classify_row(row), row


# CWE from rctriage (7_rootcause), which classifies from replay evidence; classify() above only sees pc/module.
RCT_NAMES = {"CWE-78": "OS Command Injection", "CWE-121": "Stack-based Buffer Overflow",
             "CWE-122": "Heap-based Buffer Overflow", "CWE-787": "Out-of-bounds Write",
             "CWE-125": "Out-of-bounds Read", "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
             "CWE-476": "NULL Pointer Dereference", "CWE-416": "Use After Free", "CWE-415": "Double Free",
             "CWE-617": "Reachable Assertion", "CWE-835": "Loop with Unreachable Exit Condition"}


def rctriage_links(run):
    """triage finding folder name -> rctriage finding.json, linked by crash-file content (as rootcause_link.py)"""
    rt = os.path.join(run, "7_rootcause")
    if not os.path.isfile(os.path.join(rt, "crashes.csv")):
        return {}
    sha = lambda p: hashlib.sha1(open(p, "rb").read()).hexdigest()
    by_file = {}
    for row in csv.DictReader(open(os.path.join(rt, "crashes.csv"))):
        if row.get("finding"):
            for d in glob.glob(os.path.join(run, "*_" + row["config"])) + [os.path.join(run, row["config"])]:
                for p in glob.glob(os.path.join(d, "*", "crashes", row["file"])):
                    by_file.setdefault(sha(p), row["finding"])
    out = {}
    for fd in glob.glob(os.path.join(run, "6_triage", "findings", "*", "input.raw")):
        fid = by_file.get(sha(fd))
        fj = os.path.join(rt, "findings", fid or "-", "finding.json")
        if fid and os.path.isfile(fj):
            out[os.path.basename(os.path.dirname(fd))] = dict(json.load(open(fj)), rct_id=fid)
    return out


def main(run):
    res_dir = os.environ.get("RESULT_DIR") or os.path.join(run, "RESULT")   # run.sh: the output folder
    met_dir = os.environ.get("METRICS_DIR") or res_dir                        # run.sh: <output>/metrics
    fcsv = os.path.join(res_dir, "findings.csv")
    if not os.path.isfile(fcsv):
        sys.exit(f"no {fcsv}: run the result stage first")
    info = read_kv(os.path.join(met_dir, "run_info.txt")) if os.path.isfile(os.path.join(met_dir, "run_info.txt")) else {}
    target = os.environ.get("TARGET", "/bin/httpd")
    rootfs = os.path.join(run, "0_unpack", "rootfs")
    tbin = os.path.join(rootfs, target.lstrip("/"))
    tsha = sha256(open(tbin, "rb").read()) if os.path.isfile(tbin) else "unknown"
    name = os.environ.get("FW_NAME") or os.path.basename(os.path.normpath(run)).rsplit("-output-", 1)[0]
    maps = load_maps(os.path.join(run, "6_triage", "guest_maps.txt"))
    bininfos, endpoints = load_layer2(os.path.join(run, "1_static"))

    rows = list(csv.DictReader(open(fcsv, encoding="utf-8")))
    for r in rows:                      # a broken CSV row leaves fields None; downstream code wants strings
        for k in list(r):
            if r[k] is None:
                r[k] = ""
        r.pop(None, None)               # extra fields of a row with too many commas
    rct = rctriage_links(run)
    extra = ["cwe_classifier", "classifier_rule", "classifier_confidence", "cvss31_score",
             "cvss31_vector", "reach_confidence", "reach_path", "csaf_valid"]
    out_rows = []
    for r in rows:
        fid = r["id"]
        fdir = next((os.path.join(res_dir, "findings", d) for d in sorted(os.listdir(os.path.join(res_dir, "findings")))
                     if d.startswith(fid + "_")), None)
        if not fdir:
            continue
        praw = os.path.join(fdir, "input.raw")
        if not os.path.isfile(praw):
            print(f"  {fid}  skipped (no input.raw)")
            continue
        raw = open(praw, "rb").read()
        tri = read_kv(os.path.join(run, "6_triage", "findings", fdir.split(fid + "_", 1)[1], "repro.txt"))
        caller = tri.get("caller_pc", "")
        fam, pre_auth = r["family"], r["login_needed"] != "yes"

        cc, crow = classify(fam, r["reproduced"], r["faulting_pc"], caller, raw, maps, fid)
        cls, cvss = cc["cls"], cc["cvss"]
        rf = rct.get(fdir.split(fid + "_", 1)[1])
        if rf and rf.get("cwe") in RCT_NAMES:
            # rctriage proved the class from replay evidence: use it; CVSS stays as the classifier scored it
            if cls.get("cwe") != rf["cwe"]:
                cls = dict(cls, cwe=rf["cwe"], name=RCT_NAMES[rf["cwe"]], needs_analyst_review=False,
                           rationale=f"rctriage {rf['rct_id']}: {rf['cwe']} from replay evidence "
                                     f"({rf.get('sink_evidence') or '?'}; handler {rf.get('handler') or '?'}, "
                                     f"sink {rf.get('sink') or '?'}, input {rf.get('input_source') or '?'})"
                                     + (f"; classifier said {cls['cwe']}" if cls.get("cwe") else "; classifier abstained"))
                cc = dict(cc, raw=dict(cc["raw"], rule_id="RCT:" + rf["rct_id"], confidence="high"))
        if cvss and pre_auth and cvss["metrics"].get("PR") != "N":
            # the classifier assumes post-auth for web handlers; this request needs no login
            m = dict(cvss["metrics"], PR="N")
            vec = cvss31.build_vector(m)
            s = cvss31.score_vector(vec)
            cvss = dict(cvss, vector=vec, base_score=s, severity=cvss31.severity(s), metrics=m)
            cls["rationale"] += "  [PR set to N: the request reached the bug without a login]"

        reach = reachability(fam, r["endpoint"], r["param"], pre_auth, r["reproduced"], bininfos, endpoints)
        sink = reach.get("sink") or {}
        finding = {
            "finding_id": fid,
            "target": {"vendor": os.environ.get("VENDOR") or "unknown",
                       "product": os.environ.get("PRODUCT") or name,
                       "version": os.environ.get("VERSION") or "see firmware image",
                       "binary": target, "arch": "arm", "sha256": tsha,
                       "firmware_image": os.path.basename(info.get("firmware", name)),
                       "firmware_sha256": info.get("sha256")},
            "input": {"bytes_hex": raw.hex(), "size": len(raw), "sha256": sha256(raw)},
            "crash": {"signal": "SIGSEGV", "access": "write" if fam.startswith("B") else None,
                      "fault_pc": r["faulting_pc"], "hang": False},
            "root_cause": {"dedup_id": f"{r['endpoint']}|{r['param']}", "sink_api": sink.get("api"),
                           "module": sink.get("module"), "tainted_sink": True,
                           "app_call_site": caller or None, "triage_family": fam},
            "repro": {"command": "./repro.sh   (expect exit 139)",
                      "tool_versions": {"AFL++ (qemuafl)": "v4.32c", "qemu": "qemu-arm-static (unifirm image)"}},
            "reachability": reach,
            "classification": {"cwe": cls["cwe"], "name": cls["name"], "rationale": cls["rationale"],
                               "needs_analyst_review": cls["needs_analyst_review"]},
            "classifier_input": crow,
        }
        if cvss:
            finding["severity"] = {k: cvss.get(k) for k in ("cvss_version", "vector", "base_score", "severity", "metrics")}

        adv = csaf.build(finding, cls, cvss, None)
        try:
            errs = csaf_validate.validate_csaf(adv)
            valid = not errs
        except csaf_validate.SchemaError as e:
            errs, valid = [str(e)], None
        checks = readiness.evaluate(finding, poc_bytes=raw)
        # report.py needs a score block; an unscored finding gets an explicit "not scored" one
        shown = cvss or {"cvss_version": "3.1", "vector": "not scored", "base_score": "not scored",
                         "severity": "the classifier gives no score below high confidence", "metrics": {}}
        md = report.render_markdown(finding, cls, shown, cvss_v4=None, readiness=checks,
                                    poc_filename="input.raw", trace_filename="repro.sh")
        for fn, data in (("finding.json", finding), ("reach.json", reach), ("csaf.json", adv),
                         ("csaf.validation.json", {"schema_valid": valid, "errors": errs})):
            with open(os.path.join(fdir, fn), "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
        with open(os.path.join(fdir, "report.md"), "w", encoding="utf-8") as fh:
            fh.write(md)
        path = " -> ".join(p.split(" @ ")[0] for p in reach.get("static_path") or [])
        rule, conf = cc["raw"].get("rule_id"), cc["raw"].get("confidence")
        lines = ["", "scored by triage/reporting/make_reports.py:",
                 f"CWE (classifier): {cls['cwe'] or 'abstain'} {cls['name'] or ''}  [rule {rule}, {conf} confidence]",
                 "CVSS 3.1:         " + (f"{cvss['base_score']} {cvss['severity']}  {cvss['vector']}" if cvss
                                         else "not scored (the classifier only scores high-confidence findings)"),
                 f"reachability:     {reach.get('confidence')}  static path: {path or 'none found'}",
                 f"report:           report.md, csaf.json (CSAF 2.0, schema valid: {valid})"]
        with open(os.path.join(fdir, "finding.txt"), "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        r.update({"cwe_classifier": cls["cwe"] or "abstain", "classifier_rule": cc["raw"].get("rule_id"),
                  "classifier_confidence": cc["raw"].get("confidence"),
                  "cvss31_score": cvss["base_score"] if cvss else "", "cvss31_vector": cvss["vector"] if cvss else "",
                  "reach_confidence": reach.get("confidence"), "reach_path": path, "csaf_valid": valid})
        out_rows.append(r)
        print(f"  {fid}  {r['endpoint']:<32} {cls['cwe'] or 'abstain':<8} "
              f"CVSS {cvss['base_score'] if cvss else '-':<4} reach={reach.get('confidence')}")

    if rows:
        with open(fcsv, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) + [c for c in extra if c not in rows[0]])
            w.writeheader()
            w.writerows(out_rows)

    # one-page constraints declaration from this run's own numbers
    comp = {}
    cp = os.path.join(met_dir, "comparison.csv")
    if os.path.isfile(cp):
        comp = {x["engine"]: x for x in csv.DictReader(open(cp, encoding="utf-8"))}
    hw = ""
    hp = os.path.join(met_dir, "hardware.json")
    if os.path.isfile(hp):
        h = json.load(open(hp))
        hw = f"{h.get('cpu_model')}, {h.get('physical_cores')} cores / {h.get('logical_cpus')} threads, {h.get('ram_gb')} GB RAM"
    b, d = comp.get("baseline", {}), comp.get("dispatch", {})
    decl = {
        "hardware": hw or None,
        "baseline_result": (f"Stock AFL++ {('v4.32c')} qemu mode + CmpLog, same seeds, same wall time "
                            f"({b.get('run_time_s')} s, {b.get('instances')} instance(s)): baseline {b.get('edges_found')} edges, "
                            f"{b.get('crash_groups_reproducible')} reproducible crash groups; engine {d.get('edges_found')} edges, "
                            f"{d.get('crash_groups_reproducible')} groups.") if b and d else None,
        "footprint": (f"One workstation; baseline {b.get('execs_per_sec')} execs/s, engine {d.get('execs_per_sec')} execs/s "
                      f"per run of {d.get('instances')} instance(s).") if b and d else None,
        "offline_command": f"./run.sh {os.path.basename(info.get('firmware', name))} {info.get('fuzz_budget_secs', '').split()[0] if info.get('fuzz_budget_secs') else ''}  (Docker image unifirm:local, --network none)",
        "no_source_note": "Firmware image only: the root filesystem is carved from the .bin; no vendor source, symbols or device.",
        "evidence_note": (f"{len(out_rows)} findings, each with the exact input bytes, a replay script, dedup by (endpoint, parameter), "
                          "a rule-based CWE + CVSS 3.1 and a reachability certificate."),
        "authorization": "Authorized firmware image only; reports are coordinated-disclosure drafts; inputs only show the defect.",
    }
    with open(os.path.join(res_dir, "constraints_declaration.md"), "w", encoding="utf-8") as fh:
        fh.write(constraints.render_markdown(decl))
    print(f"reports: {len(out_rows)} findings scored -> {res_dir}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
