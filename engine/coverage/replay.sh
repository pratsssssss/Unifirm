#!/bin/bash
# replay.sh <list file> <out dir>: run every input once under afl-qemu-trace with the cov.so plugin (one .cov per input:
# pairs of uint32 [start, end) of each translation block that ran). Inside unifirm. Every replay gets its own empty cwd
# (qemu-user writes guest files there), a 10 s limit and no core files.
# Env: ROOTFS (guest root), TARGET (server path), PRELOAD (guest LD_PRELOAD, colon list), GUEST_ENV (space separated
#      VAR=value for the guest), PLUGIN (cov.so), JOBS (parallel replays, default 8).
set -u
export O="$2" ROOTFS TARGET PRELOAD GUEST_ENV="${GUEST_ENV:-}" PLUGIN="${PLUGIN:-$(dirname "$0")/cov.so}"
mkdir -p "$O"
one() {
  local n=$1 f=$2 w e=(); w=$(mktemp -d); cd "$w" || return
  for v in $GUEST_ENV; do e+=(-E "$v"); done
  : > "$O/$n.cov"
  timeout 10 /afl/afl-qemu-trace -L "$ROOTFS" -plugin "$PLUGIN,arg=out=$O/$n.cov" -E "LD_PRELOAD=$PRELOAD" "${e[@]}" \
    -E HARNESS_RESP=1 "$TARGET" < "$f" > "$w/o" 2>&1
  local rc=$?
  printf '%s\t%s\t%s\t%s\n' "$n" "$rc" "$f" "$(grep -ao '\[RESP\]HTTP/1.. [0-9]*' "$w/o" | tr '\n' ' ')" >> "$O/rc.$BASHPID.txt"
  find "$w" -mindepth 1 -delete; rmdir "$w"
}
export -f one
ulimit -c 0
awk '{print NR, $0}' "$1" | xargs -P "${JOBS:-8}" -n 2 bash -c 'one "$0" "$1"'
