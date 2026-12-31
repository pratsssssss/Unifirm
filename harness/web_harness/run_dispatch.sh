#!/usr/bin/env bash
# UNIFIRM engine: all four layers wired together.
#   L1  persistent qemu-user + INST_RANGES scoping (httpd+libCfm+libcommon+grad, no uClibc)
#   L2  grammar.json / sinks.json (already produced, consumed by L3)
#   L3  structure-aware custom mutator (+ composite scheduler via patched afl)
#   L4  libdispatch_grad overflow-gradient LD_PRELOAD hook
# CmpLog + CompCov are ALSO enabled here so the comparison vs run_baseline.sh is
# fair (we beat a tuned baseline, not a hobbled one).
source "$(dirname "$0")/env.sh"
preflight

OUT="${OUT:-$ROOT/out_dispatch}"
mkdir -p "$OUT"

# --- L1a: capture /proc/self/maps once, compute INST_RANGES (httpd+libs+grad, excl uClibc) ---
say "L1: capturing guest maps + computing AFL_QEMU_INST_RANGES"
MAPS="$OUT/maps.txt"
"$(dirname "$0")/capture_maps.sh" "$MAPS"
eval "export $(python3 -I "$(dirname "$0")/emit_inst_ranges.py" "$MAPS")"
say "    AFL_QEMU_INST_RANGES=$AFL_QEMU_INST_RANGES"

# --- L4: overflow-gradient hook preloaded into the guest (its range is in INST_RANGES).
#     Order: libdl (dlsym) : harness (rehost) : grad (gradient hook). ---
QSE="LD_PRELOAD=$GUEST_LIBDL:$HARNESS_PRELOAD:$GRAD_SO"
# Propagate the optional harness/Layer-4 knobs into the guest via QEMU_SET_ENV (the
# reliable channel; afl-showmap -C does not always forward bare host env to the guest).
case "${HARNESS_OVERFLOW_ORACLE:-0}" in 0|"") ;; *) QSE="$QSE,HARNESS_OVERFLOW_ORACLE=$HARNESS_OVERFLOW_ORACLE";; esac
# P7: -x dictionary (grammar endpoints/params + GoAhead tokens); fair, on both engines.
DICT="${DICT:-$ROOT/engine/static_analysis/out/dict.txt}"; DICT_ARG=""; [ -f "$DICT" ] && DICT_ARG="-x $DICT"
case "${UNIFIRM_GRAD_DISABLE:-}"   in ""|0) ;; *) QSE="$QSE,UNIFIRM_GRAD_DISABLE=$UNIFIRM_GRAD_DISABLE";; esac
# P8: STATE-GATE -- off by default (campaign-wide; see engine/gradient_feedback/state_gate/REPORT.md).
case "${HARNESS_STATE_GATE:-}"      in ""|0) ;; *) QSE="$QSE,HARNESS_STATE_GATE=$HARNESS_STATE_GATE";; esac
export QEMU_SET_ENV="$QSE"

# --- CmpLog + CompCov (fair: on for both engines) ; toggle with CMPLOG=0 ---
# CmpLog (-c 0) runs the target TWICE per exec (a 2nd cmplog forkserver) -> ~2x cost,
# so it must earn its keep; CMPLOG=0 turns off both -c 0 and CompCov for A/B measurement.
CL_ARG="-c 0"
case "${CMPLOG:-1}" in
  0|false|no|off) CL_ARG=""; say "CmpLog+CompCov: OFF (CMPLOG=0)";;
  *)              export AFL_COMPCOV_LEVEL=2; say "CmpLog+CompCov: ON";;
esac

# --- L1b: persistent mode (OPT-IN, default OFF) --------------------------------
# P4 design (EXITS-based, loop body = httpd's service loop so a fresh webs_t is
# allocated/freed per connection -> natural per-request state reset):
#   START  = AFL_QEMU_PERSISTENT_ADDR = httpd service loop @0x2e450 (non-PIE EXEC,
#            absolute addr; it calls socketProcess@0x1c31c + the fd-dispatch@0x1c818).
#   EXITS=1: the harness _exit(0) after each request -> qemuafl resets PC to START.
#   GPR=1  : restore registers each iteration.
#   HARNESS_PERSISTENT=1 (guest env): the harness re-arms its listen fd, resets its
#            per-request phase, and re-reads the next testcase from stdin each iter.
# Enable with:  USE_PERSISTENT=1 ./run_dispatch.sh   (optionally PERSISTENT_ADDR=... ,
# USE_PERSISTENT_HOOK=1 to inject input in-memory instead of stdin re-read).
if [ "${USE_PERSISTENT:-0}" = "1" ]; then
  PADDR="${PERSISTENT_ADDR}"; case "$PADDR" in 0xd5808|"") PADDR=0x2e910;; esac  # pinned service-loop top
  export AFL_QEMU_PERSISTENT_ADDR="$PADDR"
  export AFL_QEMU_PERSISTENT_GPR=1
  export AFL_QEMU_PERSISTENT_EXITS=1
  export AFL_QEMU_PERSISTENT_CNT="$PERSISTENT_CNT"
  export QEMU_SET_ENV="$QEMU_SET_ENV,HARNESS_PERSISTENT=1"   # turn on the harness loop path
  if [ "${USE_PERSISTENT_HOOK:-0}" = "1" ] && [ -f "$PERSISTENT_HOOK" ]; then
    export AFL_QEMU_PERSISTENT_HOOK="$PERSISTENT_HOOK"
  fi
  say "persistent mode ENABLED: addr=$PADDR exits=1 gpr=1 cnt=$PERSISTENT_CNT hook=${USE_PERSISTENT_HOOK:-0}"
else
  say "persistent mode OFF (fork mode); set USE_PERSISTENT=1 to opt in"
fi

# --- L3: structure-aware custom mutator (grammar-driven); havoc/splice still run (~20%) ---
export AFL_CUSTOM_MUTATOR_LIBRARY="$MUTATOR"
# CUSTOM_MUTATOR=0: plain AFL++ havoc/splice on our seeds and dictionary (L3 and the scheduler, which lives in it, are off)
[ "${CUSTOM_MUTATOR:-1}" = 0 ] && { unset AFL_CUSTOM_MUTATOR_LIBRARY; say "L3 custom mutator: OFF (CUSTOM_MUTATOR=0)"; }
export UNIFIRM_GRAMMAR="$GRAMMAR"
# NOTE: AFL_CUSTOM_MUTATOR_ONLY is intentionally NOT set (AFL havoc/splice/CmpLog still run).
export UNIFIRM_SINKS="$SINKS"

# --- L3b composite scheduler (COMMAND-GATED) ------------------------------------
# The scheduler is wired INTO the custom mutator via afl_custom_fuzz_count/queue_get/
# queue_new_entry (no afl-fuzz patch needed): it reallocates per-seed energy toward
# endpoints nearest an UNreached dangerous sink (FishFuzz directedness, from grammar
# min_sink_dist) and toward seeds that historically found new coverage (Thompson
# bandit). The mutator runs in the host afl-fuzz process, so this is a plain host env
# var. Enable with  SCHED=1 ./run_dispatch.sh  (or UNIFIRM_SCHED=1). Default OFF.
export UNIFIRM_SCHED="${UNIFIRM_SCHED:-${SCHED:-0}}"
export UNIFIRM_SCHED_BASE="${UNIFIRM_SCHED_BASE:-256}"   # nominal custom-stage iterations
case "$UNIFIRM_SCHED" in
  1|true|yes|on|TRUE|True) say "L3b composite scheduler: ENABLED (base=$UNIFIRM_SCHED_BASE)";;
  *)                       say "L3b composite scheduler: OFF (set SCHED=1 to enable)";;
esac

# --- parallel fuzzing: CORES=1 (default) keeps single instance (dir OUT/default);
#     CORES>1 launches 1 main (-M dispatch00) + (CORES-1) secondaries (-S dispatchNN),
#     all sharing OUT; afl auto-pins each to a free core. ---
CORES="${CORES:-1}"
PIDS=()
if [ "$CORES" -le 1 ]; then
  MAIN="default"
  say "L1-L4: launching UNIFIRM for ${DURATION}s (single core)"
  AFL_AUTORESUME=1 afl-fuzz -Q $CL_ARG $DICT_ARG -m none -t "$TIMEOUT_MS" -i "$SEEDS" -o "$OUT" \
    -- "$TARGET" ${TARGET_ARGS:-} > >(tee "$OUT/fuzz.log") 2>&1 &
  PIDS+=($!)
else
  MAIN="dispatch00"
  say "L1-L4: launching UNIFIRM for ${DURATION}s on ${CORES} cores (main=$MAIN)"
  AFL_AUTORESUME=1 afl-fuzz -Q $CL_ARG $DICT_ARG -m none -t "$TIMEOUT_MS" -M "$MAIN" -i "$SEEDS" -o "$OUT" \
    -- "$TARGET" ${TARGET_ARGS:-} > >(tee "$OUT/$MAIN.log") 2>&1 &
  PIDS+=($!)
  for i in $(seq 1 $((CORES-1))); do
    S="dispatch$(printf '%02d' "$i")"
    AFL_AUTORESUME=1 afl-fuzz -Q $CL_ARG $DICT_ARG -m none -t "$TIMEOUT_MS" -S "$S" -i "$SEEDS" -o "$OUT" \
      -- "$TARGET" ${TARGET_ARGS:-} > "$OUT/$S.log" 2>&1 &
    PIDS+=($!)
  done
fi

# --- L1 stability gate: watch the main instance; if <90%, parser state is leaking ---
sleep 60
STAB=$(grep -aoE 'stability *: *[0-9.]+%' "$OUT/$MAIN/fuzzer_stats" 2>/dev/null | tail -1 || true)
say "stability after 60s ($MAIN): ${STAB:-unknown} (fork mode is typically ~100%; if persistent, lower PERSISTENT_CNT when <90%)"

# every afl-fuzz instance gone after 60 s: the campaign never started, do not sleep the whole budget
alive=0
for p in "${PIDS[@]}"; do if kill -0 "$p" 2>/dev/null; then alive=1; fi; done
if [ "$alive" = 0 ]; then
  say "ERROR: every afl-fuzz instance exited in the first 60 s (see the logs below and in $OUT)"
  tail -n 20 "$OUT/$MAIN.log" "$OUT/fuzz.log" 2>/dev/null || true
  exit 5
fi

sleep "$DURATION"
for p in "${PIDS[@]}"; do kill -INT "$p" 2>/dev/null || true; done
wait 2>/dev/null || true

say "UNIFIRM done -> $OUT ; score corpus on the SAME neutral yardstick as baseline:"
echo "  AFL_QEMU_TRACE=$AFL_QEMU_TRACE afl-showmap -C -i $OUT -o /dev/null -Q -- $TARGET"
echo "  per-core dirs: $OUT/<instance>/  ;  crashes: $OUT/*/crashes/  ;  live: afl-whatsup $OUT"
