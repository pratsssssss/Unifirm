#!/usr/bin/env bash
# RAW baseline: stock AFL++ in QEMU mode (qemuafl) on the same target, with
# NOTHING else added. No CmpLog, no CompCov, no -x
# dictionary, no custom mutator, no scheduler, no grad hook, no INST_RANGES scoping.
# The ONLY thing kept is the desock harness itself -- standing the target up at all
# (the mandatory "Harness" stage) is not a fuzzing technique, it's the floor
# every entry needs just to get bytes into the binary. Distinct from run_baseline.sh
# (which adds CmpLog+CompCov+dict for a FAIR comparison against the tuned engine);
# this script is the lower floor: zero technique, to show what naive point-and-shoot
# AFL++ qemu mode gets you.
source "$(dirname "$0")/env.sh"
preflight

OUT="${OUT:-$ROOT/out_raw_baseline}"
RAWSEEDS="${RAWSEEDS:-$ROOT/engine/mutator/seeds_raw_1}"
mkdir -p "$OUT"
[ -d "$RAWSEEDS" ] || { echo "MISSING $RAWSEEDS (one minimal seed dir)"; exit 2; }

say "RAW baseline: stock qemuafl, NO CmpLog, NO CompCov, NO dict, NO scoping, 1 seed, ${DURATION}s"

# Only the harness (mandatory substrate); no grad hook, no INST_RANGES.
export QEMU_SET_ENV="LD_PRELOAD=$GUEST_LIBDL:$HARNESS_PRELOAD"

CORES="${CORES:-1}"
PIDS=()
if [ "$CORES" -le 1 ]; then
  MAIN="default"
  AFL_AUTORESUME=1 afl-fuzz -Q -m none -t "$TIMEOUT_MS" -i "$RAWSEEDS" -o "$OUT" \
    -- "$TARGET" ${TARGET_ARGS:-} > >(tee "$OUT/fuzz.log") 2>&1 &
  PIDS+=($!)
else
  MAIN="rawbase00"
  AFL_AUTORESUME=1 afl-fuzz -Q -m none -t "$TIMEOUT_MS" -M "$MAIN" -i "$RAWSEEDS" -o "$OUT" \
    -- "$TARGET" ${TARGET_ARGS:-} > >(tee "$OUT/$MAIN.log") 2>&1 &
  PIDS+=($!)
  for i in $(seq 1 $((CORES-1))); do
    S="rawbase$(printf '%02d' "$i")"
    AFL_AUTORESUME=1 afl-fuzz -Q -m none -t "$TIMEOUT_MS" -S "$S" -i "$RAWSEEDS" -o "$OUT" \
      -- "$TARGET" ${TARGET_ARGS:-} > "$OUT/$S.log" 2>&1 &
    PIDS+=($!)
  done
fi
sleep "$DURATION"
for p in "${PIDS[@]}"; do kill -INT "$p" 2>/dev/null || true; done
wait 2>/dev/null || true

say "RAW baseline done -> $OUT ; score corpus with the neutral yardstick:"
echo "  AFL_QEMU_TRACE=$AFL_QEMU_TRACE afl-showmap -C -i $OUT -o /dev/null -Q -- $TARGET"
