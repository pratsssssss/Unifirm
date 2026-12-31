#!/usr/bin/env bash
# Capture the guest memory map AS THE FUZZER'S TRACER LOADS IT, so Layer 1 can compute
# a correct AFL_QEMU_INST_RANGES.
#
# CRITICAL: shared libs (libCfm, libcommon, libdispatch_grad) land at runtime mmap
# addresses that DIFFER between qemu builds. An earlier version captured maps with the
# toolchain qemu-arm, but the campaign runs under afl-qemu-trace (a different qemu) which
# maps those libs at completely different addresses -> the ranges missed every shared lib
# and only httpd's fixed ET_EXEC range (0x8000..) was ever instrumented. We therefore
# read the map from afl-qemu-trace itself via AFL_QEMU_DEBUG_MAPS, under the EXACT preload
# the real run uses, so the ranges match what gets fuzzed. (qemu-user has no ASLR, so the
# addresses are deterministic and stable across the campaign's forks.)
set -euo pipefail
OUT="${1:-maps.txt}"
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
ROOTFS="${ROOTFS:-$ROOT/rootfs}"
TARGET="${TARGET:-$ROOTFS/bin/httpd}"
GUEST_LIBDL="${GUEST_LIBDL:-$ROOTFS/lib/libdl.so.0}"
HARNESS_PRELOAD="${HARNESS_PRELOAD:-$HERE/libharness.so}"
GRAD_SO="${GRAD_SO:-$ROOT/engine/gradient_feedback/libdispatch_grad.uclibc.so}"

# locate afl-qemu-trace (same resolution as env.sh)
QT="${AFL_QEMU_TRACE:-}"
[ -x "$QT" ] || QT="${AFL_PATH:-/usr/lib/aflplusplus}/afl-qemu-trace"
[ -x "$QT" ] || QT="$HERE/.deps/AFLplusplus/afl-qemu-trace"
[ -x "$QT" ] || { echo "capture_maps: afl-qemu-trace not found (run build_qemuafl.sh)"; exit 2; }

# Dump the tracer's guest maps under the real preload. AFL_QEMU_DEBUG_MAPS prints the
# /proc-style map to stderr at startup; the program then runs once (harness reads an empty
# request from /dev/null and exits) -- we only need the startup map.
QEMU_LD_PREFIX="$ROOTFS" QEMU_SET_ENV="LD_PRELOAD=$GUEST_LIBDL:$HARNESS_PRELOAD:$GRAD_SO" \
  AFL_QEMU_DEBUG_MAPS=1 AFL_MAP_SIZE="${AFL_MAP_SIZE:-131072}" \
  timeout -s KILL "${MAPS_TIMEOUT:-6}" "$QT" "$TARGET" ${TARGET_ARGS:-} </dev/null 2>&1 \
  | grep -E '^[0-9a-f]+-[0-9a-f]+ ' > "$OUT" || true

[ -s "$OUT" ] || { echo "capture_maps: no maps captured from afl-qemu-trace (preload/loader issue)"; exit 3; }
echo "captured tracer maps -> $OUT ($(wc -l < "$OUT") regions)"
