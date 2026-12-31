#!/usr/bin/env bash
# Rebuild the ARM uClibc shims (harness, segloc) with the cross compiler that is already in the unifirm image
# (arm-linux-gnueabi-gcc). No uClibc sysroot is needed: the sources declare the few libc functions
# they use and resolve them from the firmware's own uClibc at run time.
#
#   docker run --rm --user $(id -u):$(id -g) -v $PWD:/work -w /work unifirm:local bash harness/web_harness/build_in_unifirm.sh [outdir]
#
# Default outdir = the paths the engine loads from (harness/web_harness/, engine/gradient_feedback/). Output ABI is patched to
# e_flags 0x5000002 (EABI5, the flags of the uClibc httpd binaries), as build_harness.sh did.
set -euo pipefail
cd "$(dirname "$0")/../.."             # project root
OUT=${1:-}
CC=arm-linux-gnueabi-gcc
CFLAGS="-Iengine/gradient_feedback/state_gate -march=armv7-a -marm -fPIC -O2 -fno-stack-protector -ffreestanding -nostdlib -shared -Wl,--hash-style=sysv"
build() {  # build <source> <output>
  $CC $CFLAGS -o "$2" "$1"
  python3 -I - "$2" <<'PY'
import struct, sys
p = sys.argv[1]; b = bytearray(open(p, 'rb').read())
struct.pack_into("<I", b, 0x24, 0x05000002)
open(p, 'wb').write(b)
PY
  echo "built $2"
}
build harness/web_harness/harness.c       "${OUT:-harness/web_harness}/libharness.so"
build harness/web_harness/segloc.c        "${OUT:-harness/web_harness}/segloc.so"
# engine/gradient_feedback/libdispatch_grad.uclibc.so stays the prebuilt file: its 160 dummy blocks must stay separate,
# and gcc -O2 may merge identical blocks. Build it only on request (BUILD_GRAD=1) and check it first.
[ "${BUILD_GRAD:-0}" = 1 ] && build engine/gradient_feedback/dispatch_grad.c "${OUT:-engine/gradient_feedback}/libdispatch_grad.uclibc.so"
true
