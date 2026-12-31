#!/bin/bash
# Adapter-driven corpus replay; run INSIDE sandbox.sh.
set -u
: "${NONNET_AFL_DIR:?}" "${NONNET_ROOTFS:?}" "${NONNET_TARGET:?}" "${NONNET_SCRIPTS_DIR:?}"
. "$NONNET_SCRIPTS_DIR/load_target_adapter.sh"
LABEL=${1:?usage: replay_corpus.sh <label> <corpus_dir>}
CORPUS=${2:?corpus_dir}
JAIL="${NONNET_JAIL_DIR:-$NONNET_SCRIPTS_DIR/jail}"
MNT=${NONNET_MNT:-/mnt}; AT=${NONNET_AT:-/tmp/at}; TD=${NONNET_T:-/tmp}   # private folders per target (scripts/jail.sh)
export PATH="$NONNET_AFL_DIR:$PATH" AFL_PATH="$JAIL"
export NONNET_TARGET_RW_DIR NONNET_TARGET_RW_FILE AFL_TMPDIR=$AT
export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
if [ "${NONNET_TARGET_NEEDS_LD_PREFIX:-1}" = 1 ]; then export QEMU_LD_PREFIX="$NONNET_ROOTFS"; else unset QEMU_LD_PREFIX; fi
DIRECT_ARGS=()
for arg in "${NONNET_TARGET_ARGS[@]}"; do
  [ "$arg" = "@@" ] && arg=$AT/.cur_input
  DIRECT_ARGS+=("$arg")
done
O="$MNT/$LABEL"
[ -e "$O" ] && { echo "refusing to overwrite $O" >&2; exit 2; }
mkdir -p "$O/edges" "$AT" "$TD"
fresh() { rm -rf "$NONNET_TARGET_RESET_DIR/$NONNET_TARGET_RESET_MKDIR"; mkdir -p "$NONNET_TARGET_RESET_DIR/$NONNET_TARGET_RESET_MKDIR"; cd "$NONNET_TARGET_CWD"; }
showmap_one() {
  rm -rf "$TD/showmap-input"; mkdir -p "$TD/showmap-input"
  cp "$1" "$TD/showmap-input/input.img"
  afl-showmap -Q -q -C -t 1000 -i "$TD/showmap-input" -o "$2" -- "$NONNET_TARGET" "${NONNET_TARGET_ARGS[@]}" >/dev/null 2>&1
}
printf "n\tname\tsize\tedges\ttuples\tconsistent\tshowmap_rc\treached_rw_dir\tverdict\ttarget_rc\tfiles\tmsg\n" > "$O/inputs.tsv"
n=0
for f in "$CORPUS"/*; do
  [ -f "$f" ] || continue
  n=$((n+1)); fresh
  showmap_one "$f" "$TD/m1"; src=$?
  reached=0; [ -n "$(find "$NONNET_TARGET_RESET_DIR/$NONNET_TARGET_RESET_MKDIR" -mindepth 1 -print -quit 2>/dev/null)" ] && reached=1
  fresh; showmap_one "$f" "$TD/m2"
  cons=0; cmp -s "$TD/m1" "$TD/m2" && cons=1
  cp "$f" "$AT/.cur_input"; fresh
  timeout 10 "$JAIL/afl-qemu-trace" "$NONNET_TARGET" "${DIRECT_ARGS[@]}" > "$TD/o" 2>&1; trc=$?
  if [ "$NONNET_TARGET_VERDICT_CLASSIFIER" = ntfs ]; then
    case "$trc" in 0) v=skipped_or_clean;; 1) v=clean;; 2) v=repaired;; 3) v=minor;; 5) v=errors;; 9) v=not_ntfs;; 14) v=inconsistent;; 139) v=crash;; 124) v=timeout;; *) v=other;; esac
  else
    if grep -q "Unpack success" "$TD/o"; then v=success
    elif grep -q "wrong format" "$TD/o"; then v=wrong_format
    elif grep -q "Unpack faild" "$TD/o"; then v=unpack_failed
    else v=other; fi
  fi
  msg=$(tail -c 300 "$TD/o" | tr '\t\n\r' '   ' | tr -cd '[:print:]' | tail -c 100)
  nfiles=$(find "$NONNET_TARGET_RESET_DIR/$NONNET_TARGET_RESET_MKDIR" -type f 2>/dev/null | wc -l)
  cut -d: -f1 "$TD/m1" | sort -u > "$O/edges/$n"
  printf "%d\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%d\t%d\t%s\n" "$n" "$(basename "$f")" "$(stat -c %s "$f")" "$(wc -l < "$O/edges/$n")" "$(wc -l < "$TD/m1")" "$cons" "$src" "$reached" "$v" "$trc" "$nfiles" "$msg" >> "$O/inputs.tsv"
done
cat "$O"/edges/* 2>/dev/null | sort -u > "$O/union_edges.txt"
{ echo "label=$LABEL adapter=$NONNET_TARGET_ADAPTER mode=${NONNET_TARGET_MODE:-default} corpus=$CORPUS files=$n"; echo "union_edges=$(wc -l < "$O/union_edges.txt")"; echo "replay_consistent=$(awk -F'\t' 'NR>1&&$6==1' "$O/inputs.tsv" | wc -l)/$n"; echo "reached_rw_dir=$(awk -F'\t' 'NR>1&&$8==1' "$O/inputs.tsv" | wc -l)/$n"; echo "verdict_counts:"; awk -F'\t' 'NR>1{c[$9]++} END{for(v in c)print v,c[v]}' "$O/inputs.tsv" | sort; } | tee "$O/summary.txt"
