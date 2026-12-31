#!/usr/bin/env python3
"""run_report.py: one combined, human-readable report for a run folder.

    python3 -I triage/reporting/run_report.py <output folder of one firmware>   (the folder that holds findings.csv)

Writes REPORT.md next to findings.csv. It only reads what the earlier stages wrote (findings.csv, findings/*/finding.txt,
findings/*/extra/rootcause_finding.json, rootcause/summary.md, metrics/*), so it can be re-run on any finished run
folder without fuzzing again. Missing files are skipped, never guessed."""
import csv, glob, json, os, sys, time
from collections import Counter, OrderedDict

OUT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
J = lambda *p: os.path.join(OUT, *p)


def read(p):
    try:
        with open(p, errors="replace") as f: return f.read()
    except OSError: return ""


def rows(p):
    try:
        with open(p, newline="") as f: return list(csv.DictReader(f))
    except OSError: return []


def kv(p):  # "key: value" lines (finding.txt, run_info.txt); the first occurrence of a key wins
    d = {}
    for line in read(p).splitlines():
        k, sep, v = line.partition(":") if ":" in line.split("=")[0] else line.partition("=")
        if sep and k.strip() and k.strip() not in d: d[k.strip()] = v.strip()
    return d


def jload(p):
    try:
        with open(p) as f: return json.load(f)
    except (OSError, ValueError): return {}


def cell(s):  # one table cell: printable text only (fuzzed requests can hold control bytes), pipes escaped
    s = str(s if s not in (None, "") else "-")
    s = "".join(c if c.isprintable() else "\\x%02x" % ord(c) for c in s)
    return s.replace("|", "\\|")
def table(head, body):
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(cell(c) for c in r) + " |" for r in body])


FIND = rows(J("findings.csv"))
info = kv(J("metrics", "run_info.txt"))
hw = jload(J("metrics", "hardware.json"))
eng = rows(J("metrics", "engine.csv"))
stimes = rows(J("metrics", "stage_times.csv"))
rcov = jload(J("metrics", "real_coverage.json"))
engine_kind = read(J("work", "5_dispatch", "engine.txt")).strip()
summary_txt = read(J("metrics", "summary.txt"))

# per finding: finding.txt fields + rctriage root cause (web) or (target, affected place) (non-network)
F = []
for r in FIND:
    d = J("findings", r.get("folder", ""))
    t = kv(os.path.join(d, "finding.txt"))
    rc = jload(os.path.join(d, "extra", "rootcause_finding.json"))
    cls = t.get("classification", r.get("cwe", ""))
    name = cls.split("(", 1)[1].rstrip(")") if "(" in cls else ""
    place = t.get("affected", "").split("(")[0].split(",")[-1].strip()
    rc_id = rc.get("id") or ("not linked (%s)" % r.get("id") if r.get("target") == "web" else "%s@%s" % (r.get("target"), place or r.get("id")))
    F.append(dict(r, cwe_name=name, rc=rc_id, handler=rc.get("handler") or "", sink=rc.get("sink") or rc.get("sink_fn") or "",
                  source=(rc.get("input_source") or "").split(" (")[0], affected=t.get("affected", ""),
                  crash_type=t.get("crash type", ""), prior=t.get("prior art", r.get("prior_art", "")), poc=t.get("poc", "")))

n = len(F)
web = [f for f in F if f.get("target") == "web"]
nonweb = [f for f in F if f.get("target") != "web"]
rcs = OrderedDict()
for f in F: rcs.setdefault(f["rc"], []).append(f)
cwes = Counter(f.get("cwe") for f in F)
cwe_name = {f.get("cwe"): f["cwe_name"] for f in F}
pre = [f for f in F if f.get("auth") == "pre"]
pre_rc = {f["rc"] for f in pre}
known = [f for f in F if f.get("prior_art") == "known"]
rep = sum(f.get("reproduced") == "yes" for f in F)
mini = sum(f.get("minimized") == "yes" for f in F)
rc_md = read(J("rootcause", "summary.md"))
# every root cause rctriage confirmed (work/7_rootcause/findings/<id>/finding.json), and those without a finding folder
RCT = OrderedDict()
for p in sorted(glob.glob(J("work", "7_rootcause", "findings", "*", "finding.json")) or glob.glob(J("work", "7_rctriage", "findings", "*", "finding.json"))):
    d = jload(p)
    if d: RCT[d.get("id") or os.path.basename(os.path.dirname(p))] = d
web_rc = {f["rc"] for f in web if f["rc"] in RCT} if RCT else {f["rc"] for f in web}
unlinked = [f for f in web if RCT and f["rc"] not in RCT]
orphans = [(k, d) for k, d in RCT.items() if k not in web_rc]
nonweb_rc = {f["rc"] for f in nonweb}
rc_head = next((l for l in rc_md.splitlines() if l.startswith("Inputs ")), "")

L = []
fw = os.path.basename(info.get("firmware", "")) or os.path.basename(OUT)
L += [f"# Result report: {fw}", "",
      f"Made {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())} by `run.sh` (stage `result`, `triage/reporting/run_report.py`). "
      "Every number below is read from a file in this folder; the file is named next to it. Nothing is estimated.", ""]

# 1. headline
L += ["## 1. Summary", ""]
if not n:
    L += ["**No findings in this run.** `findings.csv` is empty or missing (a short or a non-fuzzing run, or no crash).", ""]
else:
    L += [table(["what", "number", "source"], [
        ["findings (one folder each, deliverable format)", f"{n} ({len(web)} web server, {len(nonweb)} non-network)", "findings.csv"],
        ["reproduced in a fresh process", f"{rep} / {n}", "findings.csv `reproduced`"],
        ["minimized input", f"{mini} / {n}", "findings.csv `minimized`"],
        ["distinct root causes, web server", (f"{len(RCT)} confirmed by root-cause triage; {len(web_rc)} of them have a finding folder"
                                              + (f", {len(orphans)} only in work/7_rootcause (section 5)" if orphans else "")
                                              + (f"; {len(unlinked)} web finding(s) not linked to one" if unlinked else "")) if RCT else f"{len(web_rc)}",
         "work/7_rootcause/findings/*/finding.json; findings/*/extra/rootcause_finding.json `id`"],
        ["distinct crash places, non-network", f"{len(nonweb_rc)}", "finding.txt `affected` (stripped binaries: last block before the crash)"],
        ["distinct CWE classes", f"{len(cwes)}: " + ", ".join(f"{c} ×{k}" for c, k in cwes.most_common()), "findings.csv `cwe`"],
        ["pre-auth (no login needed)", f"{len(pre)} findings, {len(pre_rc)} root causes", "findings.csv `auth` (replayed without session cookie)"],
        ["match a published issue (prior art)", f"{len(known)} known, {n - len(known)} no match", "findings.csv `prior_art`"],
    ]), ""]
    L += ["A *finding* is one request (endpoint + parameter) or one file that crashes the target; a *root cause* is the "
          "faulty code (handler + sink + input source). Several findings can share one root cause, e.g. two parameters "
          "copied by the same unchecked `sprintf`.", ""]

# 2. the run
tot = sum(int(s.get("seconds") or 0) for s in stimes)
cores = info.get("cores_per_campaign", "")
hwl = f"{hw.get('cpu_model', '?')}, {hw.get('logical_cpus', '?')} logical CPUs, {hw.get('ram_gb', '?')} GB RAM, no GPU used" if hw else "-"
L += ["## 2. The run", "", table(["item", "value"], [
    ["firmware", os.path.basename(info.get("firmware", "-"))], ["sha256", info.get("sha256", "-")],
    ["run name", info.get("run", "-")], ["fuzzing budget per target", info.get("fuzz_budget_secs", "-")],
    ["cores", cores], ["engine", {"persistent": "ours, persistent mode", "multinode": "ours, multi-node (BSP)"}.get(engine_kind, "ours, fork mode" if os.path.isdir(J("work", "5_dispatch")) else
                                                                                        "stock AFL++ only" if os.path.isdir(J("work", "4_baseline")) else "-")],
    ["stock AFL++ baseline", info.get("baseline", "-")], ["stages requested", info.get("stages", "-")],
    ["architecture (arch stage)", info.get("arch", "-")],
    ["firmware container", f"{info.get('firmware_format', '-')}; root file system from: {info.get('rootfs_from', '-')}"],
    ["stages NOT run on this architecture", (info.get("unsupported_stages", "none") + " (not run, not passed; reasons: "
                                             "metrics/unsupported_stages.csv)") if info.get("unsupported_stages", "none") not in ("none", "") else "none"],
    *[[f"local-input campaign {r['target']}", "AFL++ QEMU on the architecture's runner, adapter seeds"
       + (" + token dictionary" if r["mode"] == "ours" else " (stock havoc baseline)")
       + "; no structure-aware mutator, not the DISPATCH web engine (engine/non_network/run_local.sh)"]
      for r in eng if r.get("target") not in ("web", "unmkpkg", "ntfs")],
    ["wall time of all stages", f"{tot} s ({tot / 60:.1f} min)" if tot else "-"], ["hardware", hwl], ["made", info.get("made", "-")],
]), ""]

# 3. CWE classes
if n:
    body = []
    for c, k in cwes.most_common():
        fs = [f for f in F if f.get("cwe") == c]
        body.append([c, cwe_name.get(c, ""), k, len({f["rc"] for f in fs}), sum(f.get("auth") == "pre" for f in fs),
                     ", ".join(sorted({f.get("target", "") for f in fs}))])
    L += ["## 3. Fault classes (CWE)", "", table(["CWE", "name", "findings", "root causes", "pre-auth", "targets"], body), ""]

# 4. findings
if n:
    body = [[f"[{f['id']}](findings/{f.get('folder')}/)", f.get("cwe"), f.get("target"), f.get("input"),
             {"pre": "pre-auth", "post": "login", "n/a": "physical/local"}.get(f.get("auth"), f.get("auth")),
             f.get("prior_art"), f"{f.get('poc_bytes')} (from {f.get('crash_bytes')})", f.get("reproduced"), f["rc"]] for f in F]
    L += ["## 4. Findings", "",
          "Each row is a folder `findings/<id>_<target>_<where>/` with `poc.raw` (minimal input, raw bytes), `repro.sh`, "
          "`finding.txt` (CWE, crash type, affected function, reachability note, prior art) and `extra/`.", "",
          table(["id", "CWE", "target", "request / input", "access", "prior art", "PoC bytes", "reproduced", "root cause"], body), ""]
    if known:
        L += ["Prior-art matches (from `finding.txt`):", ""] + [f"- {f['id']}: {f['prior']}" for f in known] + [""]

# 5. root causes
if rcs:
    body = []
    for k, fs in rcs.items():
        f0 = fs[0]
        body.append([k, f0.get("cwe"), f0["handler"] or f0["affected"].split(",")[0], f0["sink"], f0["source"],
                     "yes" if k in pre_rc else "no", ", ".join(f["id"] for f in fs)])
    L += ["## 5. Root causes", "", (rc_head + " (`rootcause/summary.md`).") if rc_head else "", "",
          table(["root cause", "CWE", "handler / place", "sink", "input source", "pre-auth", "findings"], body), ""]
if orphans:
    body = [[k, d.get("cwe"), f"{d.get('method') or ''} {d.get('endpoint') or ''}".strip(), d.get("handler"), d.get("sink"),
             (d.get("input_source") or "").split(" (")[0], d.get("members"), f"work/7_rootcause/findings/{k}/"] for k, d in orphans]
    L += [f"**{len(orphans)} root causes confirmed by the root-cause triage have no folder in `findings/`.** The final findings "
          "are built from the first triage's crash groups and linked to a root cause through their crash file; a root cause "
          "whose crashes all sit in groups linked to another root cause gets no folder of its own. Their minimal input "
          "(`poc_min.raw`), replay script (`repro.sh`) and report are in the folder named in the last column.", "",
          table(["root cause", "CWE", "request", "handler", "sink", "input source", "crash inputs", "evidence"], body), ""]

# 6. efficiency and coverage
if eng:
    body = [[e.get("target"), e.get("mode"), e.get("instances"), e.get("run_time_s"), e.get("execs_done"), e.get("execs_per_sec"),
             e.get("edges_found"), e.get("saved_crashes"), e.get("findings"), e.get("first_crash_s")] for e in eng]
    L += ["## 6. Fuzzing numbers", "", "From `metrics/engine.csv` (AFL++ `fuzzer_stats`, all instances of a campaign together).", "",
          table(["target", "engine", "instances", "time s", "execs", "execs/s", "edges", "saved crashes", "findings", "first crash s"], body), ""]
camps = rcov.get("campaigns", {}) if isinstance(rcov, dict) else {}
if camps:
    body = []
    for name, v in camps.items():
        mods = [(m, x) for m, x in v.items() if isinstance(x, dict) and "code_pct" in x]
        body.append([name] + ([f"{mods[0][0]} {mods[0][1]['code_pct']} % (reachable {mods[0][1].get('reachable_pct')} %)"] if mods else ["-"])
                    + [v.get("handlers", "-"), v.get("sinks", "-"), v.get("sinks_cmd", "-")])
    L += ["Real code coverage (`metrics/real_coverage.json`: every queue input replayed once under a coverage plugin):", "",
          table(["campaign", "server code covered", "route handlers run", "sinks reached", "command-exec sinks"], body), ""]
grp = next((l for l in summary_txt.splitlines() if "crash_groups=" in l), "")
if n and eng:
    saved = sum(int(e.get("saved_crashes") or 0) for e in eng)
    g = grp.split("crash_groups=")[1].split()[0] if grp else "-"
    L += [f"Crash funnel: {saved} saved crash files → {g} triage groups (web) → {len(RCT) or len(web_rc)} web root causes → {len(web)} web findings, {rep} of all {n} findings reproduced.", ""]

pd = read(J("patchdiff", "summary.txt"))
if pd:
    L += ["## 7. Patch diff (against the older firmware's run)", "", "```", pd.strip(), "```", "", "Details: `patchdiff/`.", ""]

# how to reproduce + folder structure
ex = F[0] if F else None
L += ["## How to reproduce a finding", "", "```",
      f"bash findings/{ex.get('folder')}/repro.sh      # prints REPRODUCED" if ex else "bash findings/<id>_<target>_<where>/repro.sh   # prints REPRODUCED",
      "```", "", "`repro.sh` replays `poc.raw` against the firmware's own binary (from `work/0_unpack/rootfs`) under QEMU. "
      "From a host it starts the Docker image itself with no network; inside the image it runs directly. Keep `work/0_unpack` when copying a run.", ""]

WORK = OrderedDict([
    ("0_unpack", "firmware unpacked; rootfs/ is the file system the repro scripts run"),
    ("1_static", "static analysis: routes, form fields, sinks, grammar, dictionary (l2b/ = real routes and fields)"),
    ("2_mutator", "structure-aware mutator and seeds (stateful/ = multi-request seeds, llm/ = LLM seeds if tag llm)"),
    ("3_gradient", "gradient shim (comparison feedback)"),
    ("4_baseline", "stock AFL++ campaign (tag baseline)"),
    ("5_dispatch", "our fuzzing campaign: one AFL++ folder per instance (p00, p01, ...) with queue/ and crashes/"),
    ("5_dispatch_bsp", "multi-node engine state (tag multinode)"),
    ("5c_coverage", "real-coverage replay of the final queue"),
    ("6_triage", "first triage: every crash replayed and grouped"),
    ("7_rootcause", "root-cause triage: shadow stack, config model, pre-auth replay, heap guard; summary.md"),
    ("8_nonnet", "non-network targets (USB file system checker, package unpacker): campaigns and crashes"),
    ("8_netsvc", "network-service targets (MIPS: odhcp6c, dnsmasq, uhttpd through the network-input shim): campaigns, "
                 "model of each daemon (netin/), self-check, crashes"),
    ("9_web", "draft web findings before finalization"),
    ("10_patchdiff", "patch-diff working files"),
])
tree = ["REPORT.md            this report (start here)",
        "README.txt           short legend of the files",
        "findings.csv         one line per finding: id, target, CWE, request, auth, prior art, PoC size, reproduced, folder",
        "findings/<id>_<target>_<where>/",
        "    poc.raw          minimal reproducing input, raw bytes",
        "    repro.sh         replays poc.raw on the firmware's binary, prints REPRODUCED",
        "    finding.txt      CWE + crash type, affected function, reachability note, prior art, how it was found",
        "    crash_input.raw  the input the fuzzer saved (before minimization)",
        "    extra/           report.md (disclosure draft), finding.json, reach.json, csaf.json, root-cause report",
        "rootcause/summary.md root-cause triage: grouping schemes, shared sinks, per root cause table",
        "metrics/             run_info.txt, engine.csv, stage_times.csv, summary.txt, real_coverage.json,",
        "                     coverage_<target>_<engine>_<instance>.csv (edges over time), hardware.json, finalize.log"]
if pd: tree.append("patchdiff/           comparison with the older firmware's run (summary.txt, version_matrix.csv, ...)")
tree.append("work/                working files of every stage:")
for d, why in WORK.items():
    if os.path.isdir(J("work", d)): tree.append(f"    {d + '/':<20} {why}")
L += ["## Folder structure", "", "```", *tree, "```", ""]
L += ["The run folder above this one also holds `RESULTS.csv` (one line per firmware of this run); `Output/ALL_RESULTS.csv` "
      "has one line per run.", ""]

with open(J("REPORT.md"), "w") as f:
    f.write("\n".join(L))
print(f"report: {J('REPORT.md')} ({n} findings, {len(RCT) or len(web_rc)} web root causes, {len(cwes)} CWE classes, {len(pre)} pre-auth)")
