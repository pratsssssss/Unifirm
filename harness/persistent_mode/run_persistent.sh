#!/usr/bin/env bash
# UNIFIRM campaign with persistent mode. Same afl-fuzz command line as server/run_dispatch.sh (L3 mutator +
# scheduler knobs, L4 grad preload, -x dict, CmpLog + CompCov, CORES), only the execution mode differs:
#   MODE=persist (default)  fork server + persistent loop at the libpm gate, state reset by pm_hook.so
#   MODE=gate               fork server at the gate, one fork per input (no loop)
#   MODE=fork               stock fork mode (libpm preloaded, falls back to stdin): the A/B reference
# CmpLog: qemuafl has no persistent loop for the CmpLog executor; that one runs in gate mode (libpm's fallback).
# Env: DURATION, CORES, OUT, TIMEOUT_MS, CMPLOG, SCHED, PM_CNT, PM_* (see pm_hook.c), all env.sh knobs.
#
# Two ways to run this (location-relative, no hard-coded mount point):
#   standalone:  core/idk.sh 'DURATION=3600 CORES=4 /core/persist/run_persistent.sh'   (mounts core/integrated/core
#                at /core; uses the default rootfs at /core/rootfs, same convention run_dispatch.sh uses alone)
#   via run.sh:  ./run.sh firmware.bin 3600 ... persist     (per-run env already exported: THIS firmware's own
#                unpacked rootfs, seeds, mutator, grammar/sinks/dict -- see run.sh's "persist" stage)
# PM_HERE, not HERE -- server/env.sh (sourced via pm_env.sh, same shell) defines its own HERE/ROOT.
PM_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$PM_HERE/pm_env.sh"     # sources server/env.sh itself; see pm_env.sh's own header
preflight
[ -f "$PM_LIB" ] && [ -f "$PM_HOOK" ] || PM_BUILD="$PM_BUILD" bash "$PM_HERE/build.sh"

MODE="${MODE:-persist}"
OUT="${OUT:-$PM_HERE/work/out_$MODE}"
mkdir -p "$OUT"

# guest knobs, as run_dispatch.sh forwards them
GE=""
case "${HARNESS_OVERFLOW_ORACLE:-0}" in 0|"") ;; *) GE="$GE,HARNESS_OVERFLOW_ORACLE=$HARNESS_OVERFLOW_ORACLE";; esac
case "${UNIFIRM_GRAD_DISABLE:-}" in ""|0) ;; *) GE="$GE,UNIFIRM_GRAD_DISABLE=$UNIFIRM_GRAD_DISABLE";; esac
export PM_GUEST_ENV="${GE#,}"

say "L1: instrumentation ranges for this preload (libpm shifts the libraries)"
INST="${INST:-$(pm_inst_ranges)}"
pm_mode "$MODE"
say "    mode=$MODE AFL_QEMU_INST_RANGES=$AFL_QEMU_INST_RANGES"
[ "$MODE" = persist ] && export PM_STATS="${PM_STATS:-$OUT/pm_stats.txt}"

DICT_ARG=""; [ -f "$DICT" ] && DICT_ARG="-x $DICT"
CL_ARG="-c 0"
case "${CMPLOG:-1}" in 0|false|no|off) CL_ARG=""; say "CmpLog+CompCov: OFF";; *) export AFL_COMPCOV_LEVEL=2;; esac
export AFL_CUSTOM_MUTATOR_LIBRARY="$MUTATOR" UNIFIRM_GRAMMAR="$GRAMMAR" UNIFIRM_SINKS="$SINKS"
[ "${CUSTOM_MUTATOR:-1}" = 0 ] && { unset AFL_CUSTOM_MUTATOR_LIBRARY; echo "L3 custom mutator: OFF (CUSTOM_MUTATOR=0)"; }
# host core_pattern is a pipe (apport) after a reboot; changing it needs a privileged container. Crashes are still
# detected from the child's exit status; this only skips afl-fuzz's start-up check. Same for every MODE.
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1

AFL_FUZZ="${AFL_PATH:-/afl}/afl-fuzz"
CORES="${CORES:-1}"
# launch <name> <role flag> <log>: one afl-fuzz instance in the background, pid -> PID[name]. AFL_AUTORESUME=1:
# a relaunch into an existing output dir resumes from that instance's queue/crashes/stats instead of starting over.
declare -A PID LOG ROLE
launch() {
  AFL_AUTORESUME=1 "$AFL_FUZZ" -Q $CL_ARG $DICT_ARG -m none -t "$TIMEOUT_MS" $2 -i "$SEEDS" -o "$OUT" \
    -- "$TARGET" ${TARGET_ARGS:-} >> "$3" 2>&1 &
  PID[$1]=$!; ROLE[$1]="$2"; LOG[$1]="$3"
}
if [ "$CORES" -le 1 ]; then
  MAIN=default; launch default "" "$OUT/fuzz.log"
else
  MAIN=p00; launch p00 "-M p00" "$OUT/p00.log"
  for i in $(seq 1 $((CORES-1))); do S="p$(printf '%02d' "$i")"; launch "$S" "-S $S" "$OUT/$S.log"; done
fi
say "launched $CORES instance(s), mode=$MODE, ${DURATION}s -> $OUT"
# Supervise for DURATION seconds: an instance that exits early (e.g. afl-fuzz "Unable to communicate with fork
# server") is logged to restarts.log with the end of its log, and resumed from its own queue for the time left.
# Restarts are counted, never hidden: check restarts.log after every campaign.
END=$((SECONDS + DURATION)); : > "$OUT/restarts.log"
while [ $SECONDS -lt $END ]; do
  sleep $(( END - SECONDS < 5 ? END - SECONDS : 5 ))
  [ $SECONDS -lt $((END - 15)) ] || continue          # too little time left to be worth a resume
  for n in "${!PID[@]}"; do
    kill -0 "${PID[$n]}" 2>/dev/null && continue
    { echo "== $(date -u +%FT%TZ) instance $n exited after $((SECONDS - END + DURATION))s of the budget; resuming for $((END - SECONDS))s"
      tail -c 4000 "${LOG[$n]}" | tr '\r' '\n' | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -E 'ABORT|Unable|Location|\[-\]' | tail -n 5
    } >> "$OUT/restarts.log"
    launch "$n" "${ROLE[$n]}" "${LOG[$n]}"
  done
done
for n in "${!PID[@]}"; do kill -INT "${PID[$n]}" 2>/dev/null || true; done
wait 2>/dev/null || true
echo "restarts: $(grep -c '^==' "$OUT/restarts.log")  (details: $OUT/restarts.log)"
for d in "$OUT"/*/fuzzer_stats; do
  awk -F' *: *' '/^(execs_done|execs_per_sec|stability|edges_found|saved_crashes|saved_hangs|run_time)/{printf "%s=%s ",$1,$2}' "$d"
  echo " <- $d"
done
