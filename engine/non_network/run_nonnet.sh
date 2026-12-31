#!/usr/bin/env bash
# run_nonnet.sh <adapter> <target> <rootfs> <campaign dir> <secs> <ours|baseline>
# One fuzzing campaign on one non-network binary of the firmware (adapter: unmkpkg = firmware package parser,
# ntfs = USB NTFS checker; any other adapter of harness/architecture/targets.py goes to run_local.sh). Runs WITHOUT root: no namespaces, no mounts, no capabilities. Called by run.sh.
#   ours      = our mutator + reset helper + stock havoc (config "mixed")
#   baseline  = stock AFL++ mutations, same flags, same budget, same jail (config "baseline")
# Containment: scripts/jail.sh + scripts/jail/afl-qemu-trace = Landlock (when the kernel has it) + write guard.
# Output under <campaign dir>: <mode>/out/default (AFL++), crashes/, replay/inputs.tsv, nonnet.txt, containment.txt
set -u
A=$1 TGT=$2 ROOT=$3 CD=$4 SECS=$5 MODE=${6:-ours}
N=$(cd "$(dirname "$0")" && pwd)
P4=$N/unmkpkg/campaign
case "$MODE" in ours) M=mixed ;; baseline) M=baseline ;; *) echo "nonnet: mode must be ours or baseline"; exit 2 ;; esac
# adapters of other architectures (harness/architecture/targets.py, backend afl-qemu-arch): run_local.sh
case "$A" in unmkpkg|ntfs) ;; *) exec bash "$N/run_local.sh" "$@" ;; esac
mkdir -p "$CD/build"
export HOME=${HOME:-/tmp}

# jail tools, built from source every run (a second)
gcc -O2 -Wall -o "$CD/build/llrun" "$N/jail/llrun.c" 2> "$CD/build/jail.log" || { echo "nonnet: llrun build failed"; exit 1; }
arm-linux-gnueabi-gcc -march=armv7-a -marm -fPIC -O2 -fno-stack-protector -ffreestanding -nostdlib -shared \
  -Wl,--hash-style=sysv -o "$CD/build/guard.so" "$N/jail/guard.c" 2>> "$CD/build/jail.log" || { echo "nonnet: guard build failed"; exit 1; }
python3 -I - "$CD/build/guard.so" <<'PY'
import struct, sys
p = sys.argv[1]; b = bytearray(open(p, 'rb').read()); struct.pack_into("<I", b, 0x24, 0x05000002); open(p, 'wb').write(b)
PY
export NONNET_JAIL_BIN="$CD/build" NONNET_GUARD_SO="$CD/build/guard.so"

case "$A" in
  unmkpkg)
    export NONNET_AFL_DIR=/afl
    rm -rf "$CD/src" && cp -r "$N/unmkpkg" "$CD/src" && make -s -C "$CD/src" unmkpkg_mutator.so || { echo "nonnet: unmkpkg mutator build failed"; exit 1; }
    cp "$CD/src/unmkpkg_mutator.so" "$CD/build/"
    export NONNET_SEEDS_DIR=$N/unmkpkg/seeds NONNET_MUTATOR_SO=$CD/build/unmkpkg_mutator.so ;;
  ntfs)
    export NONNET_AFL_DIR=${AFL4M_DIR:-/afl4m}   # 4 MiB testcase limit (images are 1.25-2 MiB) (built in the Dockerfile as /afl4m)
    mkdir -p "$CD/seeds" && cp "$N"/usb/ntfs/seeds/S*.img "$CD/seeds/"     # made once with ntfs_seedgen.py (see seeds.sha256)
    (cd "$N/usb/ntfs/seeds" && sha256sum -c --quiet seeds.sha256) || { echo "nonnet: ntfs seed checksum mismatch"; exit 1; }
    make -s -C "$N/usb/ntfs" BUILD_DIR="$CD/build" mutator || { echo "nonnet: ntfs mutator build failed"; exit 1; }
    export NONNET_SEEDS_DIR=$CD/seeds NONNET_MUTATOR_SO=$CD/build/ntfs_mutator.so ;;
  *) echo "nonnet: unknown adapter $A"; exit 2 ;;
esac
export NONNET_ROOTFS=$ROOT NONNET_CAMPAIGN_DIR=$CD NONNET_TARGET_ADAPTER=$A NONNET_TARGET=$TGT
export NONNET_RESET_SO=$CD/mutator/reset.so
bash "$P4/scripts/build_reset.sh" "$NONNET_RESET_SO" > /dev/null || { echo "nonnet: reset helper build failed"; exit 1; }

"$P4/scripts/jail.sh" /bin/bash "$P4/scripts/campaign.sh" "$M" "$SECS" 100000000 > "$CD/$M.log" 2>&1
rc=$?

mkdir -p "$CD/crashes"
cp "$CD/$M/out/default/crashes"/id:* "$CD/crashes/" 2>/dev/null
rep=0
if ls "$CD/crashes"/id:* > /dev/null 2>&1; then
  "$P4/scripts/jail.sh" /bin/bash "$P4/scripts/replay_corpus.sh" replay "$CD/crashes" > "$CD/replay.log" 2>&1
  rep=$(awk -F'\t' 'NR>1 && $10==139' "$CD/replay/inputs.tsv" 2>/dev/null | wc -l)
fi
s=$CD/$M/out/default/fuzzer_stats
v() { awk -v k="$1" '$1==k {print $3}' "$s" 2>/dev/null; }
[ -f "$CD/containment.txt.landlock" ] && ll=$(cat "$CD/containment.txt.landlock") || ll="landlock=not-active"
[ -f "$CD/containment.txt.campaign" ] && cl=$(cat "$CD/containment.txt.campaign") || cl="landlock=not-active"
g=off; [ "$A" = unmkpkg ] && g=on
echo "containment: target:$ll campaign:$cl write-guard:$g" > "$CD/containment.txt"
echo "nonnet: $A $MODE rc=$rc execs=$(v execs_done) edges=$(v edges_found) crashes=$(v saved_crashes) crashes_reproduced=$rep $(cat "$CD/containment.txt")" | tee "$CD/nonnet.txt"
