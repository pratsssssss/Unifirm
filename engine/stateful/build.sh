#!/usr/bin/env bash
# Build the STATEFUL inference harness (src/harness_stateful.c = harness/web_harness/harness.c + STATEFUL_LOG event taps in
# GetValue/SetValue/match/verify) with the cross compiler in the unifirm image: the same recipe as
# harness/web_harness/build_in_unifirm.sh (soft-float arm-linux-gnueabi-gcc, no libc at link time, e_flags 0x5000002).
#   bash engine/stateful/build.sh [out.so]      (default: engine/stateful/libharness_stateful.so)
set -euo pipefail
cd "$(dirname "$0")"
OUT=${1:-libharness_stateful.so}
arm-linux-gnueabi-gcc -march=armv7-a -marm -fPIC -O2 -fno-stack-protector -ffreestanding -nostdlib -shared \
  -Wl,--hash-style=sysv -o "$OUT" src/harness_stateful.c
python3 -I - "$OUT" <<'PY'
import struct, sys
p = sys.argv[1]; b = bytearray(open(p, 'rb').read())
struct.pack_into("<I", b, 0x24, 0x05000002)   # match httpd/uClibc ABI
open(p, 'wb').write(b)
PY
echo "built $OUT"
