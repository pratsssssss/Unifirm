#!/bin/sh
# Build engine/distributed C binaries inside unifirm:local (/work = core/ or CORE_DIR).
# Outputs exclusively into core/engine/distributed/bin/ so everything stays inside core/.
set -eu
CORE=${CORE:-$(cd "$(dirname "$0")/../.." && pwd)}
BIN="$CORE/engine/distributed/bin"
mkdir -p "$BIN"

# Locate an unpacked ARM uClibc rootfs to link det_guest.so against libc.so.0 + libdl.so.0
ROOTFS=${ROOTFS:-}
if [ -z "$ROOTFS" ] || [ ! -d "$ROOTFS/lib" ]; then
    for cand in "$CORE/rootfs" "$CORE/../work/root"; do
        if [ -d "$cand/lib" ] && [ -f "$cand/lib/libc.so.0" ]; then
            ROOTFS=$cand
            break
        fi
    done
fi

if [ -n "$ROOTFS" ] && [ -d "$ROOTFS/lib" ]; then
    arm-linux-gnueabi-gcc -O2 -shared -fPIC -nostdlib -fno-builtin -Wall -Wextra \
      -Wl,--hash-style=sysv -L"$ROOTFS/lib" -l:libc.so.0 -l:libdl.so.0 -Wl,-rpath-link,"$ROOTFS/lib" \
      -o "$BIN/det_guest.so" "$CORE/engine/distributed/worker/det_guest.c"
else
    echo "ERROR: ROOTFS with lib/libc.so.0 is required to build det_guest.so" >&2
    exit 2
fi

gcc -O2 -shared -fPIC -Wall -Wextra -o "$BIN/det_host.so" "$CORE/engine/distributed/worker/det_host.c" -ldl
gcc -O2 -Wall -Wextra -o "$BIN/det_worker" "$CORE/engine/distributed/worker/det_worker.c" -ldl

# Ensure Layer-3 custom mutator is compiled
if [ -f "$CORE/engine/mutator/Makefile" ] && [ ! -f "$CORE/engine/mutator/dispatch_mutator.so" ]; then
    make -C "$CORE/engine/mutator" dispatch_mutator.so >/dev/null
fi

echo "built $BIN/{det_guest.so,det_host.so,det_worker}"
