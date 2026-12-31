#!/usr/bin/env bash
# run_netsvc.sh <adapter> <target> <rootfs> <campaign dir> <secs> <ours|baseline>
# One AFL++ QEMU campaign on one network daemon of the image (category network-service of
# harness/architecture/targets.py: odhcp6c, dnsmasq_query, dnsmasq_upstream, uhttpd), started by run.sh's netsvc stage.
# No root. Same output layout as engine/non_network/run_local.sh, under 8_netsvc/<adapter>/ instead of 8_nonnet/:
#   <mixed|baseline>/out/default (AFL++), crashes/, seeds/, netin/ (the model: args.txt env.txt model.txt dict.txt
#   + conf files), build/ (shim, mutator, jail), launch.txt, selfcheck/ + selfcheck.txt, static.json, replay.json
#   (how finalize.py replays a crash), replay.tsv, coverage.txt, reach.txt, containment.txt, stage_status.tsv,
#   netsvc.txt (one summary line)
#
# How an input reaches the daemon: harness/netin/netin.c (LD_PRELOAD through AFL_PRELOAD) swaps the daemon's socket
# for a socketpair when it binds/uses it and delivers the input as packets / one TCP connection
# (docs/MIPS_NETWORK_TARGETS.md). The daemon's command line, the shim channels, seeds and dictionary come from
# engine/netsvc/openwrt_model.py, which reads the image's own configuration files.
#   ours      = model seeds + dictionary (-x) + AFL++ havoc (+ the HTTP grammar mutator for uhttpd)   ("mixed")
#   baseline  = model seeds + stock AFL++ havoc; same shim, runner, instrumentation, budget, timeout and jail
# The shim is needed in both modes: without it no input reaches the daemon at all.
# Runtime checks before the campaign (a failure is reported, never counted as a campaign): fuzz.py re-validates the
# ELF profile (ET_EXEC or the MIPS16 PIE profile), the firmware sysroot and the runner manifest; the self-check runs
# every valid-*/malformed-* seed once under plain QEMU in the jail and needs at least one valid-* seed whose shim log
# matches the adapter's selfcheck_log, and (if there are malformed-* seeds) at least one malformed-* seed that does not.
# Containment: engine/non_network/jail/llrun (Landlock): writes only below <campaign dir> and /dev/shm.
# NETSVC_CHECK_ONLY=1 stops after the launch validation and the self-check (no campaign; the summary line says so).
set -u
A=$1 TGT=$2 ROOT=$3 CD=$4 SECS=$5 MODE=${6:-ours}
N=$(cd "$(dirname "$0")" && pwd)
CODE=$(cd "$N/../.." && pwd)
case "$MODE" in ours) M=mixed ;; baseline) M=baseline ;; *) echo "netsvc: mode must be ours or baseline"; exit 2 ;; esac
AE=$(dirname "$ROOT")/arch.env
mkdir -p "$CD/build" "$CD/selfcheck"
fail() { echo "netsvc: $A $MODE FAILED: $*" | tee "$CD/netsvc.txt"; exit 1; }
[ -f "$AE" ] || fail "no $AE (run the arch stage)"
. "$AE"
spec=$(python3 -I "$CODE/harness/architecture/targets.py" spec "$A") || fail "no adapter spec for $A"
eval "$spec"
REL=${TGT#"$ROOT"/}
echo "$REL" > "$CD/target.txt"
[ "$ARCH_AFL_STATUS" = ok ] || fail "AFL++ QEMU runner for $ARCH_FAMILY: $ARCH_AFL_STATUS"
command -v "$QEMU_USER" > /dev/null || [ -x "$QEMU_USER" ] || fail "QEMU user binary $QEMU_USER not found"
case "$ARCH_FAMILY" in
  mips32le) end=le; SHIM=$CD/build/netin-mipsel.so ;;
  mips32be) end=be; SHIM=$CD/build/netin-mips.so ;;
  *) fail "no network-input shim build for $ARCH_FAMILY" ;;
esac

# tools: jail, shim (one source, built for this byte order), grammar mutator
gcc -O2 -Wall -o "$CD/build/llrun" "$CODE/engine/non_network/jail/llrun.c" 2> "$CD/build/jail.log" || fail "llrun build failed"
bash "$CODE/harness/netin/build.sh" "$CD/build" "$end" > "$CD/build/netin.log" 2>&1 || fail "shim build failed (see $CD/build/netin.log)"
MUT=""
if [ "$MODE" = ours ] && [ "$MUTATOR" = http ]; then
  gcc -O2 -Wall -shared -fPIC -o "$CD/build/http_mutator.so" "$N/http_mutator.c" 2> "$CD/build/mutator.log" || fail "HTTP mutator build failed"
  MUT=$CD/build/http_mutator.so
fi

# the model: command line, shim channels, seeds and dictionary from the image's configuration files
rm -rf "$CD/netin" "$CD/seeds"
python3 -I "$N/openwrt_model.py" "$MODEL" "$ROOT" "$CD/netin" > "$CD/model.log" 2>&1 || fail "model: $(tail -n 1 "$CD/model.log")"
cp -r "$CD/netin/seeds" "$CD/seeds"
targs=(); mapfile -t targs < "$CD/netin/args.txt"
nenv=(); while IFS= read -r l; do [ -n "$l" ] && nenv+=("$l"); done < "$CD/netin/env.txt"
pre=$SHIM; for p in $PRELOAD; do [ -f "$ROOT/$p" ] && pre="$pre:/$p"; done
# static facts of the target and the libraries it is instrumented with (imports, sink imports, MIPS16)
mods=("$REL"); for p in $PRELOAD; do mods+=("$p"); done
for m in ${INST_RANGES//,/ }; do
  f=$(cd "$ROOT" && ls -d lib/"$m"* usr/lib/"$m"* 2>/dev/null | head -n 1); [ -n "$f" ] && mods+=("$f")
done
python3 -I "$N/static_report.py" "$ROOT" "$CD/static.json" "${mods[@]}" > "$CD/static.log" 2>&1 || echo "static report failed (see $CD/static.log)" >&2

# replay description for finalize.py and repro.sh ({ROOTFS} {NETIN} {SHIM} are filled in at replay time)
python3 -I - "$CD" "$ROOT" "$REL" "$SHIM" "$PRELOAD" > "$CD/replay.json" <<'PY'
import json, sys
cd, root, rel, shim, preload = sys.argv[1:6]
sub = lambda v: v.replace(cd + "/netin", "{NETIN}").replace(root, "{ROOTFS}")
args = [sub(a.rstrip("\n")) for a in open(cd + "/netin/args.txt", encoding="utf-8")]
env = dict(l.rstrip("\n").split("=", 1) for l in open(cd + "/netin/env.txt", encoding="utf-8") if "=" in l)
print(json.dumps({"target": rel, "args": args, "env": {k: sub(v) for k, v in env.items()},
                  "preload": ["{SHIM}"] + ["/" + p for p in preload.split()], "shim": shim.rsplit("/", 1)[1],
                  "stdin": True}, indent=1))
PY

envs=("${nenv[@]}")
afl_env=(--env "AFL_PRELOAD=$pre")
for e in "${nenv[@]}"; do afl_env+=(--env "$e"); done
[ -n "$INST_RANGES" ] && afl_env+=(--env "AFL_QEMU_INST_RANGES=$INST_RANGES")
if [ -n "$MUT" ]; then afl_env+=(--env "AFL_CUSTOM_MUTATOR_LIBRARY=$MUT" --env "HTTP_GRAMMAR=$CD/netin/grammar.txt"); fi
fz=(python3 -E -s "$CODE/harness/architecture/fuzz.py" --target "$TGT" --input-dir "$CD/seeds" --output-dir "$CD/$M/out"
    --afl-path "$ARCH_AFL" --sysroot "$ROOT" --duration "$SECS" --timeout-ms "$TIMEOUT_MS" --input-mode stdin --cwd "$CD"
    "${afl_env[@]}")
for a in "${targs[@]}"; do fz+=("--target-arg=$a"); done
if [ "$MODE" = ours ]; then fz+=("--afl-arg=-x" "--afl-arg=$CD/netin/dict.txt"); fi
export AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 PYTHONDONTWRITEBYTECODE=1

# launch check first: profile (incl. PIE), sysroot and runner manifest; no campaign
{ "${fz[@]}" --dry-run; echo "environment: AFL_PRELOAD=$pre ${nenv[*]}${INST_RANGES:+ AFL_QEMU_INST_RANGES=$INST_RANGES}${MUT:+ AFL_CUSTOM_MUTATOR_LIBRARY=$MUT}"; } \
  > "$CD/launch.txt" 2>&1 || fail "launch rejected by harness/architecture/fuzz.py: $(grep -m1 'fuzz launch failed' "$CD/launch.txt")"

# one execution under plain QEMU in the jail (self-check, crash replay); $2 = shim log file or ""
run1() {
  local log=${2:-}
  ( cd "$CD" && "$CD/build/llrun" --rw "$CD" -- env "${envs[@]}" ${log:+NETIN_LOG=$log} \
      timeout 20 "$QEMU_USER" -L "$ROOT" -E "LD_PRELOAD=$pre" "$TGT" "${targs[@]}" < "$1" > /dev/null 2>&1 )
}
acc_valid=0 rej_bad=0 n_bad=0 n_valid=0; : > "$CD/selfcheck.txt"
for f in "$CD"/seeds/valid-* "$CD"/seeds/malformed-*; do
  [ -f "$f" ] || continue
  b=$(basename "$f"); lg=$CD/selfcheck/$b.log; rm -f "$lg"
  run1 "$f" "$lg"; r=$?
  m=0; grep -qE -- "$SELFCHECK_LOG" "$lg" 2>/dev/null && m=1
  echo "$b rc=$r matched=$m $(grep -m1 'exit(0)' "$lg" 2>/dev/null | sed 's/^netin: //')" >> "$CD/selfcheck.txt"
  case "$b" in
    valid-*) n_valid=$((n_valid + 1)); [ "$m" = 1 ] && acc_valid=1 ;;
    *) n_bad=$((n_bad + 1)); [ "$m" = 0 ] && rej_bad=1 ;;
  esac
done
[ "$n_valid" -gt 0 ] || fail "self-check: the model made no valid-* seed"
[ "$acc_valid" = 1 ] || fail "self-check: no valid-* seed was accepted by the daemon (no shim log line matches '$SELFCHECK_LOG'; see $CD/selfcheck/)"
[ "$n_bad" = 0 ] || [ "$rej_bad" = 1 ] || fail "self-check: every malformed-* seed was accepted too (see $CD/selfcheck.txt)"

# NETSVC_CHECK_ONLY=1: everything above (tools, model, launch validation, self-check) and no campaign
if [ "${NETSVC_CHECK_ONLY:-0}" = 1 ]; then
  echo "netsvc: $A check-only ok: $(awk '/^profile:/{print "profile=" $2}' "$CD/launch.txt") selfcheck=$(grep -c 'matched=1' "$CD/selfcheck.txt")/$(grep -c . "$CD/selfcheck.txt")-matched arch=$ARCH_FAMILY (no campaign)" | tee "$CD/netsvc.txt"
  exit 0
fi
mkdir -p "$CD/$M"
"$CD/build/llrun" --status "$CD/containment.txt.campaign" --rw "$CD" --rw /dev/shm -- "${fz[@]}" > "$CD/$M.log" 2>&1
rc=$?

# crashes: each replayed twice under plain QEMU (no AFL++), same shim, environment and arguments
mkdir -p "$CD/crashes"
cp "$CD/$M/out/default/crashes"/id:* "$CD/crashes/" 2>/dev/null
rep=0; printf 'input\trc1\trc2\n' > "$CD/replay.tsv"
for f in "$CD"/crashes/id:*; do
  [ -f "$f" ] || continue
  run1 "$f"; r1=$?; run1 "$f"; r2=$?
  printf '%s\t%s\t%s\n' "$(basename "$f")" "$r1" "$r2" >> "$CD/replay.tsv"
  [ "$r1" = "$r2" ] && [ "$r1" -gt 128 ] && [ "$r1" -lt 160 ] && rep=$((rep + 1))
done

# coverage: the final queue replayed with afl-showmap on the same runner and environment (union of edge-map
# entries). With instrumented libraries a second pass instruments the main binary only, so the libraries' share shows.
showmap() {  # showmap <out map> [extra env...]
  ( cd "$CD" && env "${envs[@]}" AFL_PRELOAD="$pre" AFL_PATH="$ARCH_AFL" QEMU_LD_PREFIX="$ROOT" "${@:2}" \
      timeout 900 "$ARCH_AFL/afl-showmap" -Q -C -m none -t "$TIMEOUT_MS" -i "$q" -o "$1" -- "$TGT" "${targs[@]}" ) \
    >> "$CD/coverage.log" 2>&1 && grep -c . "$1" 2>/dev/null || echo -
}
cov=- covmain=-
q="$CD/$M/out/default/queue"
if [ -d "$q" ] && [ -x "$ARCH_AFL/afl-showmap" ]; then
  : > "$CD/coverage.log"
  if [ -n "$INST_RANGES" ]; then
    cov=$(showmap "$CD/coverage.map" AFL_QEMU_INST_RANGES="$INST_RANGES")
    covmain=$(showmap "$CD/coverage.main.map")
  else
    cov=$(showmap "$CD/coverage.map"); covmain=$cov
  fi
fi
echo "replayed_edges=$cov main_binary_edges=$covmain queue_inputs=$(ls "$q" 2>/dev/null | grep -c '^id:') instrumented=$(basename "$TGT")${INST_RANGES:+,$INST_RANGES} runner=$ARCH_AFL (afl-showmap -C on the final queue)" > "$CD/coverage.txt"

# reachability evidence: the adapter's note and the image files that start or configure the daemon
b=$(basename "$TGT")
{ echo "$REACH_NOTE"
  echo "exposure: $EXPOSURE; authentication before the parser: ${AUTH:-?}"
  echo "files in the image that reference '$b' (first 50):"
  grep -rlIF --exclude="$b" -- "$b" "$ROOT/etc" "$ROOT/lib" "$ROOT/sbin" "$ROOT/usr/share" 2>/dev/null | sed "s|^$ROOT||" | sort | head -n 50 | sed 's/^/  /'
  echo "model (derived from the image's configuration): $CD/netin/model.txt"
  sed 's/^/  /' "$CD/netin/model.txt"
} > "$CD/reach.txt"

# what this target has in place of each ARM web-pipeline stage (the ARM stages stay UNSUPPORTED on MIPS)
{ printf 'arm_stage\tstatus_for_%s\twhat\n' "$A"
  printf 'detect\treplaced\tregistry discovery (targets.py): binary present, profile %s, required config files present\n' "$(awk '/^profile:/{print $2}' "$CD/launch.txt")"
  printf 'bootcheck\treplaced\tself-check: valid-* seeds accepted, malformed-* rejected (selfcheck.txt)\n'
  printf 'static\tpartial\timports, sink imports and GOT slots per module (static.json); call sites not resolved (MIPS16)\n'
  printf 'interfaces\treplaced\tinterface model from the image configuration (netin/model.txt%s)\n' "$([ -f "$CD/netin/routes.json" ] && echo ', netin/routes.json')"
  printf 'mutator\t%s\t%s\n' "$([ -n "$MUT" ] && echo implemented || echo dictionary)" "$([ -n "$MUT" ] && echo 'HTTP grammar mutator (http_mutator.c) + dictionary + havoc' || echo 'protocol dictionary (netin/dict.txt) + havoc')"
  printf 'sequences\tpartial\tmulti-packet inputs (len16 records) per exchange; no request-sequence inference\n'
  printf 'gradient\tunsupported\tno MIPS build of the gradient shim (engine/gradient_feedback)\n'
  printf 'dispatch\treplaced\tAFL++ QEMU campaign through the network-input shim (%s)\n' "$M"
  printf 'coverage\timplemented\tafl-showmap queue replay, main binary and instrumented libraries (coverage.txt)\n'
  printf 'triage\timplemented\tcrash replay x2 + finalize.py (signal, module-relative PC, CWE from the signal)\n'
  printf 'rootcause\tunsupported\ttriage/root_cause is ARM-only (pact.c, ctx.c)\n'
  printf 'patchdiff\tunsupported\ttriage/patch_diff replays ARM web findings only\n'
} > "$CD/stage_status.tsv"

s=$CD/$M/out/default/fuzzer_stats
v() { awk -v k="$1" '$1==k {print $3}' "$s" 2>/dev/null; }
cl=$(cat "$CD/containment.txt.campaign" 2>/dev/null || echo "landlock=not-active")
echo "containment: campaign+target:$cl write-guard:off (runner $(basename "$ARCH_AFL"), $ARCH_FAMILY)" > "$CD/containment.txt"
[ -f "$s" ] || fail "campaign did not start (rc=$rc), see $CD/$M.log: $(grep -a -m1 -E 'PROGRAM ABORT|ERROR|fuzz launch failed' "$CD/$M.log")"
echo "netsvc: $A $MODE rc=$rc execs=$(v execs_done) edges=$(v edges_found) crashes=$(v saved_crashes) crashes_reproduced=$rep replayed_edges=$cov main_binary_edges=$covmain arch=$ARCH_FAMILY $(cat "$CD/containment.txt")" | tee "$CD/netsvc.txt"
