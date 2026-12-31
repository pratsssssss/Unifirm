#!/usr/bin/env bash
# Cross-compile libharness.so (ARMv7-A, uClibc: sysv hash + e_flags 0x5000002)
# using the Layer-4 ARM toolchain (ARM_PREFIX). Setup only; loop stays offline.
set -euo pipefail
cd "$(dirname "$0")"
ARM_PREFIX="${ARM_PREFIX:-$(cd ../../engine/gradient_feedback && pwd)/toolchain}"
PR="$ARM_PREFIX/root"; BIN="$PR/usr/bin"
export LD_LIBRARY_PATH="$PR/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
[ -x "$BIN/arm-linux-gnueabihf-ld" ] || { echo "ARM toolchain missing; run ../../engine/gradient_feedback/fetch_toolchain.sh"; exit 2; }

clang --target=arm-linux-gnueabihf -march=armv7-a -mfloat-abi=hard -mfpu=vfpv3-d16 \
      -fPIC -O2 -Wall -c harness.c -o harness.o
"$BIN/arm-linux-gnueabihf-ld" -shared --hash-style=sysv -o libharness.so harness.o
python3 -I - <<'PY'
import struct; p="libharness.so"; b=bytearray(open(p,'rb').read())
struct.pack_into("<I",b,0x24,0x05000002); open(p,'wb').write(b)   # match httpd/uClibc ABI
PY
echo "built libharness.so:  $("$BIN/arm-linux-gnueabihf-readelf" -h libharness.so | grep -oE 'Flags.*')"
echo "undefined (runtime) syms: $("$BIN/arm-linux-gnueabihf-readelf" --dyn-syms libharness.so | awk '$7=="UND"{print $8}' | tr '\n' ' ')"
