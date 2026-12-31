#!/bin/bash
# campaign.sh <mode> <seconds> <exec_cap>   -- run INSIDE sandbox.sh
#
# Modes (all use identical AFL++ flags, seeds, limits, reset hook and jail):
#   baseline | dry-baseline   Config A: stock AFL++ mutations; only the reset
#                             helper is loaded.
#   custom   | dry-custom     Config B: selected target mutator + reset helper,
#                             AFL_CUSTOM_MUTATOR_ONLY=1 (stock havoc/splice off).
#   mixed    | dry-mixed      Config C: selected target mutator + reset helper,
#                             AFL_CUSTOM_MUTATOR_ONLY unset (custom stage plus
#                             stock havoc/splice).
# P4.0 executed baseline/custom (without the jail). mixed was first run in P4.1.
#
# Target invocation constraints (established in P4.0):
#   * short @@ path: AFL_TMPDIR=/tmp/at gives @@ = /tmp/at/.cur_input (the
#     target cannot open a ~90-byte path);
#   * RELATIVE extraction dir x with cwd=/tmp/w (an absolute dir makes the
#     target create an empty mirror of it under its cwd);
#   * the reset helper wipes /tmp/w after EVERY execution (leftover files change
#     the next execution's coverage).
# P4.1 adds the target jail: AFL_PATH points at scripts/jail, whose
# afl-qemu-trace wrapper makes everything except /tmp/w and the input file
# /tmp/at/.cur_input read-only for the target, and -N so AFL++ rewrites that
# file in place.
#
# Optional env: NONNET_RESET_SO (default /mnt/mutator/reset.so), NONNET_MUTATOR_SO,
# NONNET_SEEDS_DIR, NONNET_AFL_CPU (core for afl-fuzz -b), NONNET_RUN_ID (recorded only).
set -u
: "${NONNET_AFL_DIR:?run via sandbox.sh}" "${NONNET_ROOTFS:?}" "${NONNET_SCRIPTS_DIR:?}"
. "$NONNET_SCRIPTS_DIR/load_target_adapter.sh"
: "${NONNET_TARGET:?}" "${NONNET_SEEDS_DIR:?}" "${NONNET_MUTATOR_SO:?}"
: "${NONNET_TARGET_CWD:?}" "${NONNET_TARGET_RW_DIR:?}" "${NONNET_TARGET_RW_FILE:?}"
: "${NONNET_TARGET_RESET_DIR:?}" "${NONNET_TARGET_RESET_MKDIR:?}"

MODE=${1:?usage: campaign.sh <mode> <seconds> <exec_cap>}
DUR=${2:?seconds}
ECAP=${3:?exec_cap}

AFL=$NONNET_AFL_DIR
RO=$NONNET_ROOTFS
MNT=${NONNET_MNT:-/mnt}; AT=${NONNET_AT:-/tmp/at}      # private folders per target (scripts/jail.sh); old paths = defaults
RESET=${NONNET_RESET_SO:-$MNT/mutator/reset.so}
JAIL="${NONNET_JAIL_DIR:-$NONNET_SCRIPTS_DIR/jail}"
LOGDIR=$MNT/logs
OUT="$MNT/$MODE/out"

case "$MODE" in
  baseline|dry-baseline|custom|dry-custom|mixed|dry-mixed) ;;
  *) echo "campaign.sh: unknown mode '$MODE'" >&2; exit 2 ;;
esac
[ -f "$RESET" ] || { echo "campaign.sh: missing $RESET (run scripts/build_reset.sh)" >&2; exit 2; }
[ -x "$JAIL/afl-qemu-trace" ] || { echo "campaign.sh: missing $JAIL/afl-qemu-trace" >&2; exit 2; }
[ -e "$OUT" ] && { echo "campaign.sh: refusing to reuse existing output dir $OUT" >&2; exit 2; }

export PATH="$AFL:$PATH"
if [ "${NONNET_TARGET_NEEDS_LD_PREFIX:-1}" = 1 ]; then
  export QEMU_LD_PREFIX="$RO"
else
  unset QEMU_LD_PREFIX
fi
export AFL_PATH="$JAIL"                   # -> jail/afl-qemu-trace (target jail)
export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1
export AFL_TMPDIR=$AT                     # @@ -> $AT/.cur_input (short path)
export NONNET_RESET_DIR="$NONNET_TARGET_RESET_DIR" NONNET_RESET_MKDIR="$NONNET_TARGET_RESET_MKDIR"
export NONNET_TARGET_RW_DIR NONNET_TARGET_RW_FILE
export NONNET_RESET_STATS="$LOGDIR/${MODE}_reset_stats.txt"
if [ "${NONNET_TARGET_TRIM_POLICY:-}" = disable ]; then
  export AFL_DISABLE_TRIM=1
else
  unset AFL_DISABLE_TRIM
fi
mkdir -p "$AT" "$NONNET_TARGET_CWD" "$NONNET_TARGET_RESET_DIR/$NONNET_TARGET_RESET_MKDIR" "$LOGDIR" "$MNT/$MODE"
# Do NOT pre-create /tmp/at/.cur_input: AFL++ aborts at startup if AFL_TMPDIR
# already contains it (P4.1 pilot 1). The jail creates it when the forkserver
# starts, after that check; with -N AFL++ then rewrites the same inode.

case "$MODE" in
  custom|dry-custom)
    [ -f "$NONNET_MUTATOR_SO" ] || { echo "campaign.sh: missing $NONNET_MUTATOR_SO (build the selected adapter mutator)" >&2; exit 2; }
    export AFL_CUSTOM_MUTATOR_LIBRARY="$NONNET_MUTATOR_SO;$RESET"
    export AFL_CUSTOM_MUTATOR_ONLY=1 ;;
  mixed|dry-mixed)
    [ -f "$NONNET_MUTATOR_SO" ] || { echo "campaign.sh: missing $NONNET_MUTATOR_SO (build the selected adapter mutator)" >&2; exit 2; }
    export AFL_CUSTOM_MUTATOR_LIBRARY="$NONNET_MUTATOR_SO;$RESET"
    unset AFL_CUSTOM_MUTATOR_ONLY ;;
  *)
    export AFL_CUSTOM_MUTATOR_LIBRARY="$RESET"
    unset AFL_CUSTOM_MUTATOR_ONLY ;;
esac

CPUARG=()
[ -n "${NONNET_AFL_CPU:-}" ] && CPUARG=(-b "$NONNET_AFL_CPU")

{
  echo "mode=$MODE dur=$DUR exec_cap=$ECAP run_id=${NONNET_RUN_ID:-} cpu=${NONNET_AFL_CPU:-auto}"
  echo "start_utc=$(date -u +%FT%TZ)"
  echo "AFL_CUSTOM_MUTATOR_LIBRARY=$AFL_CUSTOM_MUTATOR_LIBRARY"
  echo "AFL_CUSTOM_MUTATOR_ONLY=${AFL_CUSTOM_MUTATOR_ONLY:-unset}"
  echo "AFL_PATH=$AFL_PATH (target jail)  NONNET_TARGET_RW_DIR=$NONNET_TARGET_RW_DIR"
  echo "reset_so_sha256=$(sha256sum "$RESET" | cut -c1-64)"
  case "$MODE" in *custom|*mixed) echo "mutator_so_sha256=$(sha256sum "$NONNET_MUTATOR_SO" | cut -c1-64)";; esac
  echo "target_adapter=$NONNET_TARGET_ADAPTER mode=${NONNET_TARGET_MODE:-default} max_input=$NONNET_TARGET_MAX_INPUT_SIZE trim=$NONNET_TARGET_TRIM_POLICY"
  echo "cmd: afl-fuzz -Q -N -m none -t 1000 ${CPUARG[*]} -V $DUR -E $ECAP -i $NONNET_SEEDS_DIR -o $OUT -- $NONNET_TARGET ${NONNET_TARGET_ARGS[*]} (cwd=$NONNET_TARGET_CWD)"
} > "$LOGDIR/${MODE}_meta.txt"

# -N (P4.1): rewrite /tmp/at/.cur_input in place instead of unlink+create, so the
# jail's single-file read-write bind stays valid. Same for every mode.
cd "$NONNET_TARGET_CWD"
afl-fuzz -Q -N -m none -t 1000 "${CPUARG[@]}" -V "$DUR" -E "$ECAP" -i "$NONNET_SEEDS_DIR" -o "$OUT" \
  -- "$NONNET_TARGET" "${NONNET_TARGET_ARGS[@]}"
rc=$?
{ echo "afl_rc=$rc"; echo "end_utc=$(date -u +%FT%TZ)"; } >> "$LOGDIR/${MODE}_meta.txt"
exit $rc
