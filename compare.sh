#!/usr/bin/env bash
# compare.sh: our engine against stock AFL++ (qemu mode) on the same firmware, with the SAME budget and the SAME
# number of cores. Two runs of run.sh, then one table.
#
#   ./compare.sh <firmware.bin> [secs]
#
# Runs   ./run.sh <fw> <secs>            (ours: all targets of the image)
#        ./run.sh <fw> <secs> baseline  (stock AFL++ on the same targets)
# next to each other, each on its own half of the CPUs (docker --cpuset-cpus), so both see the same hardware at the
# same time. SEQUENTIAL=1: one after the other, each on all CPUs. CPUS="0-7" limits the CPUs used (default: all).
# Result: Output/<stamp>_compare/comparison.csv (per target: ours vs baseline; plus real-coverage columns for the web
# server when both runs have metrics/real_coverage.json, run.sh stage coverage), coverage_<target>.csv (edges over
# time, both), and the two full run folders <stamp>_compare_ours/ and <stamp>_compare_baseline/.
# Settings of run.sh (BASELINE=raw|raw_cmplog|fair, STATEFUL_SECS, ...) apply to both runs.
set -euo pipefail
cd "$(dirname "$0")"
FW=${1:?usage: compare.sh <firmware.bin> [secs]}
SECS=${2:-3600}
STAMP=$(date +%Y-%m-%d_%H%M%S)
BASE=${OUTPUT:-$PWD/Output}
mkdir -p "$BASE"

# the CPUs to share
if [ -n "${CPUS:-}" ]; then LIST=$CPUS; else LIST="0-$(( $(nproc) - 1 ))"; fi
expand() { local x; for x in ${1//,/ }; do case $x in *-*) seq "${x%-*}" "${x#*-}" ;; *) echo "$x" ;; esac; done; }
mapfile -t ALL < <(expand "$LIST")
N=${#ALL[@]}
join() { local IFS=,; echo "$*"; }
if [ -n "${IN_IMAGE:-}" ] || [ "${SEQUENTIAL:-0}" = 1 ] || [ "$N" -lt 2 ]; then
  SEQ=1; CPU_A=$(join "${ALL[@]}"); CPU_B=$CPU_A; CORES_EACH=$N
else
  SEQ=0; H=$(( N / 2 ))
  CPU_A=$(join "${ALL[@]:0:H}"); CPU_B=$(join "${ALL[@]:H:H}"); CORES_EACH=$H
fi
echo "compare: $(basename "$FW"), ${SECS}s each, $CORES_EACH core(s) each, $([ $SEQ = 1 ] && echo one after the other || echo "side by side: ours on CPUs $CPU_A, baseline on CPUs $CPU_B")"

go() {  # go <label> <cpuset> [tag]
  CORES=$CORES_EACH CPUSET=$2 RUN=${STAMP}_compare_$1 ./run.sh "$FW" "$SECS" ${3:+$3} > "$BASE/${STAMP}_compare_$1.log" 2>&1 || echo "compare: run '$1' failed, see $BASE/${STAMP}_compare_$1.log" >&2
}
if [ $SEQ = 1 ]; then go ours "$CPU_A"; go baseline "$CPU_B" baseline
else go ours "$CPU_A" & go baseline "$CPU_B" baseline & wait; fi

CMP=$BASE/${STAMP}_compare; mkdir -p "$CMP"
python3 -I - "$BASE/${STAMP}_compare_ours" "$BASE/${STAMP}_compare_baseline" "$CMP" "$CORES_EACH" "$SECS" <<'PY'
import csv, glob, os, sys
ours_run, base_run, out, cores, secs = sys.argv[1:6]
def load(run):
    f = glob.glob(os.path.join(run, "*", "metrics", "engine.csv"))
    return ({r["target"]: r for r in csv.DictReader(open(f[0]))}, os.path.dirname(os.path.dirname(f[0]))) if f else ({}, None)
O, od = load(ours_run); B, bd = load(base_run)
import json
def realcov(run_dir):   # metrics/real_coverage.json (stage coverage): the web campaign's replayed coverage
    f = os.path.join(run_dir or "", "metrics", "real_coverage.json")
    if not run_dir or not os.path.isfile(f): return {}
    camps = json.load(open(f)).get("campaigns", {})
    v = next(iter(camps.values()), {})
    mods = [m for m, x in v.items() if isinstance(x, dict) and "code_pct" in x]
    return {"real_code_pct": v[mods[0]]["code_pct"] if mods else "-",
            "real_reachable_pct": v[mods[0]]["reachable_pct"] if mods else "-",
            "handlers": v.get("handlers", "-"), "sinks": v.get("sinks", "-"), "cmd_sinks": v.get("sinks_cmd", "-")}
RO, RB = realcov(od), realcov(bd)
rcols = ["real_code_pct", "real_reachable_pct", "handlers", "sinks", "cmd_sinks"] if RO and RB else []
cols = ["edges_found", "execs_per_sec", "saved_crashes", "findings", "first_crash_s", "edges_per_cpu_s", "findings_per_core_hour", "run_time_s"]
with open(os.path.join(out, "comparison.csv"), "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["target", "cores_each", "budget_s"] + [f"ours_{c}" for c in cols] + [f"baseline_{c}" for c in cols]
               + [f"ours_{c}" for c in rcols] + [f"baseline_{c}" for c in rcols])
    for t in sorted(set(O) | set(B)):
        web = t.startswith("web")   # real coverage is measured for the web server campaign only
        w.writerow([t, cores, secs] + [O.get(t, {}).get(c, "-") for c in cols] + [B.get(t, {}).get(c, "-") for c in cols]
                   + [RO.get(c, "-") if web else "-" for c in rcols] + [RB.get(c, "-") if web else "-" for c in rcols])
def series(run_dir, target):
    ser = {}
    for f in glob.glob(os.path.join(run_dir, "metrics", f"coverage_{target}_*_*.csv")):
        pts = []
        for line in open(f):
            if line.startswith("#") or not line.strip(): continue
            p = [x.strip() for x in line.split(",")]
            try: pts.append((int(p[0]), int(p[12])))
            except (ValueError, IndexError): pass
        for t, e in pts: ser[t] = max(ser.get(t, 0), e)
    out_s, best = [], 0
    for t in sorted(ser): best = max(best, ser[t]); out_s.append((t, best))
    return out_s
for t in sorted(set(O) | set(B)):
    so = series(od, t) if od else []; sb = series(bd, t) if bd else []
    ts = sorted({x for x, _ in so} | {x for x, _ in sb})
    def at(s, x):
        v = 0
        for tt, e in s:
            if tt <= x: v = e
        return v
    with open(os.path.join(out, f"coverage_{t}.csv"), "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["seconds", "ours_edges", "baseline_edges"])
        for x in ts: w.writerow([x, at(so, x), at(sb, x)])
print(open(os.path.join(out, "comparison.csv")).read())
PY
echo "compare: $CMP"
