#!/bin/bash
# real_coverage.sh <work dir> <metrics dir> <campaign folder name> ...   (run.sh stage "coverage", inside the image)
#
# Real coverage of a campaign: every input of its final queue is run once under afl-qemu-trace with the cov.so plugin
# (records each block that ran), then measure.py reports the share of the server's code (layer2's function list) that
# ran, route handlers entered, sink call sites reached. AFL's edges_found is a hashed count with no denominator, so it
# cannot say "how much of the server"; this can.
# Env (from run.sh): ROOTFS TARGET GUEST_LIBDL HARNESS_ENV L2 COV_SECS (time cap per campaign, default 900)
#   COV_MAX (inputs per campaign, default 3000) JOBS (parallel replays).
# Writes <work>/5c_coverage/ (lists, .cov, guest_maps.txt, measure.log) and <metrics>/real_coverage.json.
set -u
H=$(cd "$(dirname "$0")" && pwd); W=$1; MET=$2; shift 2
CV=$W/5c_coverage; rm -rf "$CV"; mkdir -p "$CV"
COV_SECS=${COV_SECS:-900}; COV_MAX=${COV_MAX:-3000}; JOBS=${JOBS:-4}

# the plugin: built into the image (Dockerfile, /opt/cov/cov.so); else built here (gcc + qemuafl header, no network)
PLUGIN=/opt/cov/cov.so
if [ ! -f "$PLUGIN" ]; then
  PLUGIN=$CV/cov.so
  bash "$H/build.sh" "$PLUGIN" > "$CV/build.log" 2>&1 || { echo "coverage: cov.so build failed, see $CV/build.log"; exit 0; }
fi
PRELOAD=$ROOTFS$GUEST_LIBDL:/work/harness/web_harness/libharness.so:/work/engine/gradient_feedback/libdispatch_grad.uclibc.so

# route list for the handler count: the same list whether layer2b fed the engine or not (fair L2B=0/1 comparison):
# layer2b's own if it ran, else recover.py into 5c_coverage/ (measurement only), else rctriage's routes.py
routes=$L2/l2b/routes.tsv
if [ ! -s "$routes" ]; then
  python3 -I "$H/../interface_recovery/recover.py" "$ROOTFS$TARGET" "$L2" "$W/0_unpack/target.env" - "$CV/routes" > "$CV/routes.log" 2>&1
  routes=$CV/routes/routes.tsv
fi
if [ ! -s "$routes" ]; then
  python3 -I /work/triage/root_cause/routes.py "$ROOTFS$TARGET" "$CV/routes.tsv" >> "$CV/routes.log" 2>&1
  routes=$CV/routes.tsv
fi
[ -f "$routes" ] || { routes=$CV/routes.tsv; : > "$routes"; }

# module load bases: guest maps from the same emulator binary and preload the replay uses
genv=(); for v in $HARNESS_ENV; do genv+=(-E "$v"); done
d=$(mktemp -d)
( cd "$d" && timeout 30 /afl/afl-qemu-trace -L "$ROOTFS" -E "LD_PRELOAD=$PRELOAD" "${genv[@]}" \
    -E "HARNESS_DUMPMAPS=$CV/guest_maps.txt" "$ROOTFS$TARGET" < /dev/null > /dev/null 2>&1 )
find "$d" -mindepth 1 -delete; rmdir "$d"
[ -s "$CV/guest_maps.txt" ] || { echo "coverage: no guest maps dump (HARNESS_DUMPMAPS), skipped"; exit 0; }

args=(); caps=()
for k in "$@"; do
  find "$W/$k" -path '*/queue/id:*' -type f 2>/dev/null | sort > "$CV/$k.all"
  head -n "$COV_MAX" "$CV/$k.all" > "$CV/$k.list"
  t0=$(date +%s)
  timeout "$COV_SECS" env ROOTFS="$ROOTFS" TARGET="$ROOTFS$TARGET" PRELOAD="$PRELOAD" GUEST_ENV="$HARNESS_ENV" \
    PLUGIN="$PLUGIN" JOBS="$JOBS" bash "$H/replay.sh" "$CV/$k.list" "$CV/cov_$k"
  rc=$?
  caps+=("$k:$(wc -l < "$CV/$k.all"):$(wc -l < "$CV/$k.list"):$(ls "$CV/cov_$k" 2>/dev/null | grep -c '\.cov$'):$([ $rc = 124 ] && echo 1 || echo 0):$(( $(date +%s) - t0 ))")
  args+=("$k=$CV/cov_$k")
done
python3 -I "$H/measure.py" "$L2" "$routes" "$CV/guest_maps.txt" "${args[@]}" > "$CV/measure.log" 2> "$CV/measure.err" \
  || { echo "coverage: measure.py failed, see $CV/measure.err"; exit 0; }
python3 -I - "$CV/measure.log" "$MET/real_coverage.json" "$routes" "$COV_SECS" "$COV_MAX" "${caps[@]}" <<'EOF'
import json, sys
log, out, routes, secs, mx = sys.argv[1:6]
lines = [json.loads(l) for l in open(log) if l.strip()]
res = {"method": "every input of the final queue replayed once under cov.so (engine/coverage)",
       "denominators": lines[0]["denominators"], "routes_file": routes,
       "caps": {"COV_SECS": int(secs), "COV_MAX": int(mx)}, "campaigns": {}}
cap = {}
for c in sys.argv[6:]:
    k, total, listed, replayed, timed, took = c.split(":")
    cap[k] = {"queue_inputs": int(total), "inputs_listed": int(listed), "inputs_replayed": int(replayed),
              "time_capped": timed == "1", "input_capped": int(total) > int(listed), "replay_secs": int(took)}
for l in lines[1:]:
    res["campaigns"][l["corpus"]] = dict(l, **cap.get(l["corpus"], {}))
json.dump(res, open(out, "w"), indent=1)
for k, v in res["campaigns"].items():
    mods = {m: x for m, x in v.items() if isinstance(x, dict) and "code_pct" in x}
    srv = next(iter(mods))
    print(f"{'real_cov':<12} {k}: {srv} code {mods[srv]['code_pct']}% (reachable {mods[srv]['reachable_pct']}%), "
          f"handlers {v['handlers']}, sinks {v['sinks']}, cmd sinks {v['sinks_cmd']}; "
          + ", ".join(f"{m} {x['code_pct']}%" for m, x in mods.items() if m != srv)
          + f"; replayed {v.get('inputs_replayed')}/{v.get('queue_inputs')}"
          + (" (time cap hit)" if v.get("time_capped") else "") + (" (input cap hit)" if v.get("input_capped") else ""))
EOF
