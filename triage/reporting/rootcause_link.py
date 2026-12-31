#!/usr/bin/env python3
"""Link triage findings (6_triage/findings/<name>/input.raw) to rctriage findings (7_rootcause/).

    python3 -I triage/reporting/rootcause_link.py <run output folder>

The input.raw of a triage finding is a copy of one AFL crash file. rctriage's crashes.csv names, per crash file
(config = 4_baseline/5_dispatch campaign, file = crash file name), the rctriage finding it went into. The match is
by file content (sha1), so a finding is linked only to the rctriage finding of that very input.
Prints one line per linked triage finding: <finding folder name> TAB <handler> <sink> <CWE> (rctriage Fnnn)
"""
import csv, glob, hashlib, json, os, sys

o = sys.argv[1]
rt = os.path.join(o, "7_rootcause")
if not os.path.exists(os.path.join(rt, "crashes.csv")):
    sys.exit(0)
sha = lambda p: hashlib.sha1(open(p, "rb").read()).hexdigest()
by_file = {}
camp = {"baseline": "4_baseline", "dispatch": "5_dispatch"}
for row in csv.DictReader(open(os.path.join(rt, "crashes.csv"))):
    if not row.get("finding"):
        continue
    for p in glob.glob(os.path.join(o, camp.get(row["config"], row["config"]), "*", "crashes", row["file"])):
        by_file.setdefault(sha(p), row["finding"])
for fd in sorted(glob.glob(os.path.join(o, "6_triage", "findings", "*", "input.raw"))):
    fid = by_file.get(sha(fd))
    fj = os.path.join(rt, "findings", fid or "-", "finding.json")
    if not fid or not os.path.exists(fj):
        continue
    f = json.load(open(fj))
    sink = f.get("sink") or "-"
    if f.get("sink_fn"):
        sink += f" ({f['sink_fn']})"
    print(f"{os.path.basename(os.path.dirname(fd))}\t{f.get('handler') or '?'} {sink} {f.get('cwe') or '?'} "
          f"(rctriage {fid}, input {f.get('input_source') or '?'})")
