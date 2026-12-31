#!/usr/bin/env bash
# Capture the guest memory map as afl-qemu-trace loads it UNDER THE STATEFUL PRELOAD
# (stateful harness only, NO grad.so -> no synthetic gradient edges), then emit
# AFL_QEMU_INST_RANGES covering only the firmware code (MODULES, default httpd + libCfm + libcommon).
# qemu-user has no ASLR so the addresses are stable across the campaign's forks.
# Env (run.sh stateful stage): ROOTFS, STATEFUL_TARGET, GUEST_LIBDL, STATEFUL_HARN, STATEFUL_OUT, AFL_PATH, MODULES
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOTFS="${ROOTFS:-$HERE/rootfs}"
TARGET="$ROOTFS${STATEFUL_TARGET:-/bin/httpd}"
DL="$ROOTFS${GUEST_LIBDL:-/lib/libdl.so.0}"
HARN="${STATEFUL_HARN:-$HERE/libharness_stateful.so}"
QT="${AFL_PATH:-/afl}/afl-qemu-trace"
OUTD="${STATEFUL_OUT:-$HERE}"; mkdir -p "$OUTD/out"
MAPS="$OUTD/out/maps.stateful.txt"

QEMU_LD_PREFIX="$ROOTFS" QEMU_SET_ENV="LD_PRELOAD=$DL:$HARN" \
  AFL_QEMU_DEBUG_MAPS=1 AFL_MAP_SIZE="${AFL_MAP_SIZE:-131072}" \
  timeout -s KILL "${MAPS_TIMEOUT:-6}" "$QT" "$TARGET" </dev/null 2>&1 \
  | grep -E '^[0-9a-f]+-[0-9a-f]+ ' > "$MAPS" || true
[ -s "$MAPS" ] || { echo "capture_maps: no maps captured"; exit 3; }
echo "captured maps -> $MAPS ($(wc -l < "$MAPS") regions)"

# Emit INST_RANGES for firmware code only (exclude uClibc/ld, grad.so not present).
python3 -I - "$MAPS" "${MODULES:-bin/httpd lib/libCfm.so lib/libcommon.so}" > "$OUTD/out/inst_ranges.env" <<'PY'
import sys, re, os
INCLUDE = [("/" + m.lower().lstrip("/")) for m in sys.argv[2].split()]
mod={}
for line in open(sys.argv[1]):
    m=re.match(r'([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+\S+\s+\S+\s+(.*)$', line)
    if not m: continue
    s,e,perms,path=int(m.group(1),16),int(m.group(2),16),m.group(3),m.group(4).strip()
    if not path or 'x' not in perms: continue
    if not any(path.lower().endswith(x) for x in INCLUDE): continue
    lo,hi=mod.get(path,(s,e)); mod[path]=(min(lo,s),max(hi,e))
assert mod, "no firmware modules found in maps"
ranges=[]
for path,(lo,hi) in sorted(mod.items(), key=lambda kv: kv[1][0]):
    ranges.append(f"0x{lo:x}-0x{hi:x}")
    sys.stderr.write(f"  instrument {path:40} 0x{lo:x}-0x{hi:x}\n")
print("AFL_QEMU_INST_RANGES=" + ",".join(ranges))
PY
echo "--- inst ranges ---"; cat "$OUTD/out/inst_ranges.env"
