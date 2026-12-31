#!/usr/bin/env bash
# run_local.sh <adapter> <target> <rootfs> <campaign dir> <secs> <ours|baseline>
# One AFL++ QEMU campaign on one local-input binary of ANY supported architecture (adapters with backend
# afl-qemu-arch in harness/architecture/targets.py, e.g. jsonfilter on OpenWrt MIPS32 LE/BE). Called by
# run_nonnet.sh. No root. Same output layout as run_nonnet.sh, so run.sh's summary, finalize.py and engine.csv read
# it unchanged:
#   <campaign dir>/<mixed|baseline>/out/default (AFL++), crashes/, seeds/, nonnet.txt, containment.txt,
#   target.txt (path in the image), launch.txt (exact command), coverage.txt, reach.txt, replay.tsv,
#   selfcheck.txt (adapters with selfcheck_rc: one line per valid-*/malformed-* seed and its exit code, before the campaign)
#
# Runtime: the image's arch stage (0_unpack/arch.env, next to <rootfs>) gives the QEMU user binary and the AFL++ QEMU
# runner of the architecture; harness/architecture/fuzz.py re-validates ELF profile, firmware sysroot (interpreter,
# every DT_NEEDED library, ABI, byte order) and the runner manifest (family, CPU target, commits, SHA256) before
# the campaign, and refuses to start otherwise (reported, never counted as a campaign).
#   ours      = adapter seeds + adapter token dictionary (-x) + AFL++ havoc    (directory "mixed", as run_nonnet.sh)
#   baseline  = adapter seeds + stock AFL++ havoc, same runner, budget, timeout and jail
# There is no structure-aware custom mutator for these adapters (unlike unmkpkg/ntfs); "ours" is dictionary-guided.
# Containment: engine/non_network/jail/llrun (Landlock, no root): writes only below <campaign dir> and /dev/shm.
set -u
A=$1 TGT=$2 ROOT=$3 CD=$4 SECS=$5 MODE=${6:-ours}
N=$(cd "$(dirname "$0")" && pwd)
CODE=$(cd "$N/../.." && pwd)
case "$MODE" in ours) M=mixed ;; baseline) M=baseline ;; *) echo "nonnet: mode must be ours or baseline"; exit 2 ;; esac
AE=$(dirname "$ROOT")/arch.env
fail() { echo "nonnet: $A $MODE FAILED: $*" | tee "$CD/nonnet.txt"; exit 1; }
mkdir -p "$CD/build" "$CD/replay"
[ -f "$AE" ] || fail "no $AE (run the arch stage)"
. "$AE"
spec=$(python3 -I "$CODE/harness/architecture/targets.py" spec "$A") || fail "no adapter spec for $A"
eval "$spec"
echo "${TGT#"$ROOT"/}" > "$CD/target.txt"
[ "$ARCH_AFL_STATUS" = ok ] || fail "AFL++ QEMU runner for $ARCH_FAMILY: $ARCH_AFL_STATUS"
command -v "$QEMU_USER" > /dev/null || [ -x "$QEMU_USER" ] || fail "QEMU user binary $QEMU_USER not found"

gcc -O2 -Wall -o "$CD/build/llrun" "$N/jail/llrun.c" 2> "$CD/build/jail.log" || fail "llrun build failed"
rm -rf "$CD/seeds"; cp -r "$CORPUS" "$CD/seeds" || fail "no corpus $CORPUS"
targs=(); eval "targs=($TARGET_ARGS)"
# -E -s (not -I): fuzz.py (multi-arch, unchanged) imports its sibling modules from its own directory
fz=(python3 -E -s "$CODE/harness/architecture/fuzz.py" --target "$TGT" --input-dir "$CD/seeds" --output-dir "$CD/$M/out"
    --afl-path "$ARCH_AFL" --sysroot "$ROOT" --duration "$SECS" --timeout-ms "$TIMEOUT_MS" --input-mode "$INPUT_MODE")
for a in "${targs[@]}"; do fz+=("--target-arg=$a"); done
if [ "$MODE" = ours ] && [ -n "$DICT" ]; then fz+=("--afl-arg=-x" "--afl-arg=$DICT"); fi
export AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 PYTHONDONTWRITEBYTECODE=1

# launch check first: profile, sysroot and runner manifest (no campaign); a rejection is a failure, not a result
"${fz[@]}" --dry-run > "$CD/launch.txt" 2>&1 || fail "launch rejected by harness/architecture/fuzz.py: $(tail -n 1 "$CD/launch.txt")"
# adapter self-check (adapters with selfcheck_rc in targets.py), each seed run once under plain QEMU in the same jail:
# at least one valid-* seed must exit with an accepted code AND, if the corpus has malformed-* seeds, at least one of
# them must not (so a binary that ignores its input does not pass). A binary that is present but cannot parse the input
# (e.g. a BusyBox without the tar applet or without gzip) is a failure with its reason, not a campaign.
if [ -n "${SELFCHECK_RC:-}" ]; then
  acc_valid=0 rej_bad=0 n_bad=0; : > "$CD/selfcheck.txt"
  for f in "$CD"/seeds/valid-* "$CD"/seeds/malformed-*; do
    [ -f "$f" ] || continue
    if [ "$INPUT_MODE" = stdin ]; then
      "$CD/build/llrun" --rw "$CD" -- timeout 20 "$QEMU_USER" -L "$ROOT" "$TGT" "${targs[@]}" < "$f" > /dev/null 2> "$CD/selfcheck.err"
    else
      "$CD/build/llrun" --rw "$CD" -- timeout 20 "$QEMU_USER" -L "$ROOT" "$TGT" "${targs[@]//@@/$f}" < /dev/null > /dev/null 2> "$CD/selfcheck.err"
    fi
    r=$?
    echo "$(basename "$f") rc=$r $(head -c 200 "$CD/selfcheck.err" | tr '\n' ' ')" >> "$CD/selfcheck.txt"
    accepted=0; for ok in $SELFCHECK_RC; do [ "$r" = "$ok" ] && accepted=1; done
    case "$(basename "$f")" in
      valid-*) [ "$accepted" = 1 ] && acc_valid=1 ;;
      *) n_bad=$((n_bad + 1)); [ "$accepted" = 0 ] && rej_bad=1 ;;
    esac
  done
  rm -f "$CD/selfcheck.err"
  [ "$acc_valid" = 1 ] || fail "self-check: no valid-* seed exited with ${SELFCHECK_RC// /|} under $(basename "$QEMU_USER") (first: $(head -n 1 "$CD/selfcheck.txt"))"
  [ "$n_bad" = 0 ] || [ "$rej_bad" = 1 ] || fail "self-check: all $n_bad malformed-* seeds were accepted too: the binary does not parse the input as this adapter expects (see $CD/selfcheck.txt)"
fi
mkdir -p "$CD/$M"
"$CD/build/llrun" --status "$CD/containment.txt.campaign" --rw "$CD" --rw /dev/shm -- "${fz[@]}" > "$CD/$M.log" 2>&1
rc=$?

# crashes: replay each twice with the plain QEMU user binary (no AFL++), same arguments and input mode
mkdir -p "$CD/crashes"
cp "$CD/$M/out/default/crashes"/id:* "$CD/crashes/" 2>/dev/null
run1() {  # run1 <input file> -> exit code of the target under plain QEMU
  if [ "$INPUT_MODE" = stdin ]; then
    timeout 20 "$QEMU_USER" -L "$ROOT" "$TGT" "${targs[@]}" < "$1" > /dev/null 2>&1
  else
    timeout 20 "$QEMU_USER" -L "$ROOT" "$TGT" "${targs[@]//@@/$1}" < /dev/null > /dev/null 2>&1
  fi
}
rep=0; printf 'input\trc1\trc2\n' > "$CD/replay.tsv"
for f in "$CD"/crashes/id:*; do
  [ -f "$f" ] || continue
  run1 "$f"; r1=$?; run1 "$f"; r2=$?
  printf '%s\t%s\t%s\n' "$(basename "$f")" "$r1" "$r2" >> "$CD/replay.tsv"
  [ "$r1" = "$r2" ] && [ "$r1" -gt 128 ] && [ "$r1" -lt 160 ] && rep=$((rep + 1))
done

# coverage: replay the final queue with afl-showmap on the same runner (union of AFL++ edge-map entries)
cov=-
q="$CD/$M/out/default/queue"
if [ -d "$q" ] && [ -x "$ARCH_AFL/afl-showmap" ]; then
  AFL_PATH="$ARCH_AFL" QEMU_LD_PREFIX="$ROOT" timeout 600 "$ARCH_AFL/afl-showmap" -Q -C -m none -t "$TIMEOUT_MS" \
    -i "$q" -o "$CD/coverage.map" -- "$TGT" "${targs[@]}" > "$CD/coverage.log" 2>&1 \
    && cov=$(grep -c . "$CD/coverage.map" 2>/dev/null || echo 0)
fi
echo "replayed_edges=$cov queue_inputs=$(ls "$q" 2>/dev/null | grep -c '^id:') runner=$ARCH_AFL (afl-showmap -C on the final queue)" > "$CD/coverage.txt"

# reachability evidence: files of the image that name the target (callers), the binary itself excluded
b=$(basename "$TGT")
{ echo "$REACH_NOTE"
  if [ -n "${REACH_PATTERN:-}" ]; then   # adapter-specific caller pattern (e.g. the tar applet inside busybox)
    echo "files in the image that match '$REACH_PATTERN' (first 50):"
    grep -rlIE --exclude="$b" -- "$REACH_PATTERN" "$ROOT" 2>/dev/null | sed "s|^$ROOT||" | sort | head -n 50 | sed 's/^/  /'
  else
    echo "files in the image that reference '$b' (first 50):"
    grep -rlIF --exclude="$b" -- "$b" "$ROOT" 2>/dev/null | sed "s|^$ROOT||" | sort | head -n 50 | sed 's/^/  /'
  fi
} > "$CD/reach.txt"

s=$CD/$M/out/default/fuzzer_stats
v() { awk -v k="$1" '$1==k {print $3}' "$s" 2>/dev/null; }
cl=$(cat "$CD/containment.txt.campaign" 2>/dev/null || echo "landlock=not-active")
echo "containment: campaign+target:$cl write-guard:off (runner $(basename "$ARCH_AFL"), $ARCH_FAMILY)" > "$CD/containment.txt"
[ -f "$s" ] || fail "campaign did not start (rc=$rc), see $CD/$M.log: $(grep -a -m1 -E 'PROGRAM ABORT|ERROR|fuzz launch failed' "$CD/$M.log")"
echo "nonnet: $A $MODE rc=$rc execs=$(v execs_done) edges=$(v edges_found) crashes=$(v saved_crashes) crashes_reproduced=$rep replayed_edges=$cov arch=$ARCH_FAMILY $(cat "$CD/containment.txt")" | tee "$CD/nonnet.txt"
