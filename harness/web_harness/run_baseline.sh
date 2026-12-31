#!/usr/bin/env bash
# Fair baseline: STOCK qemuafl with CmpLog + CompCov ENABLED.
# Same target, same seeds, same machine, same budget as run_dispatch.sh.
# No custom mutator, no INST_RANGES scoping, no persistent mode, no grad hook --
# so the only differences versus run_dispatch.sh are our novel layers.
source "$(dirname "$0")/env.sh"
preflight

OUT="${OUT:-$ROOT/out_baseline}"
mkdir -p "$OUT"

say "baseline: stock qemuafl + CmpLog(-c 0) + CompCov(level 2), ${DURATION}s"

# CompCov: split multi-byte comparisons (token/magic-value coverage)
export AFL_COMPCOV_LEVEL=2
# P7: same -x dictionary as dispatch (fairness)
DICT="${DICT:-$ROOT/engine/static_analysis/out/dict.txt}"; DICT_ARG=""; [ -f "$DICT" ] && DICT_ARG="-x $DICT"
# run the target through the desock harness (rehosting infra, same as dispatch);
# NO grad hook here -- that is Layer 4, part of our engine, not the baseline.
QSE="LD_PRELOAD=$GUEST_LIBDL:$HARNESS_PRELOAD"
# same over-long-copy oracle as dispatch (fairness): propagate it into the guest if set
case "${HARNESS_OVERFLOW_ORACLE:-0}" in 0|"") ;; *) QSE="$QSE,HARNESS_OVERFLOW_ORACLE=$HARNESS_OVERFLOW_ORACLE";; esac
export QEMU_SET_ENV="$QSE"

# -Q qemu mode; -c 0 enables CmpLog using the same target binary (RedQueen)
# CORES=1 (default) = single instance (dir OUT/default); CORES>1 = 1 main + secondaries.
CORES="${CORES:-1}"
PIDS=()
if [ "$CORES" -le 1 ]; then
  MAIN="default"
  AFL_AUTORESUME=1 afl-fuzz -Q -c 0 $DICT_ARG -m none -t "$TIMEOUT_MS" -i "$SEEDS" -o "$OUT" \
    -- "$TARGET" ${TARGET_ARGS:-} > >(tee "$OUT/fuzz.log") 2>&1 &
  PIDS+=($!)
else
  MAIN="baseline00"
  say "baseline on ${CORES} cores (main=$MAIN)"
  AFL_AUTORESUME=1 afl-fuzz -Q -c 0 $DICT_ARG -m none -t "$TIMEOUT_MS" -M "$MAIN" -i "$SEEDS" -o "$OUT" \
    -- "$TARGET" ${TARGET_ARGS:-} > >(tee "$OUT/$MAIN.log") 2>&1 &
  PIDS+=($!)
  for i in $(seq 1 $((CORES-1))); do
    S="baseline$(printf '%02d' "$i")"
    AFL_AUTORESUME=1 afl-fuzz -Q -c 0 $DICT_ARG -m none -t "$TIMEOUT_MS" -S "$S" -i "$SEEDS" -o "$OUT" \
      -- "$TARGET" ${TARGET_ARGS:-} > "$OUT/$S.log" 2>&1 &
    PIDS+=($!)
  done
fi
sleep "$DURATION"
for p in "${PIDS[@]}"; do kill -INT "$p" 2>/dev/null || true; done
wait 2>/dev/null || true

say "baseline done -> $OUT ; score corpus with the neutral yardstick:"
echo "  AFL_QEMU_TRACE=$AFL_QEMU_TRACE afl-showmap -C -i $OUT -o /dev/null -Q -- $TARGET"
echo "  per-core dirs: $OUT/<instance>/  ;  crashes: $OUT/*/crashes/  ;  live: afl-whatsup $OUT"
