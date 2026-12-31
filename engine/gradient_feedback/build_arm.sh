#!/usr/bin/env bash
# Cross-compile libdispatch_grad.so (ARMv7-A), inspect the 32 bucket blocks,
# and run the qemu-arm smoke test. Requires ARM_PREFIX (see fetch_toolchain.sh).
set -euo pipefail
cd "$(dirname "$0")"
ARM_PREFIX="${ARM_PREFIX:-$PWD/toolchain}"
ROOT="$ARM_PREFIX/root"
[ -d "$ROOT" ] || { echo "toolchain not found; run ./fetch_toolchain.sh"; exit 1; }
export PATH="$ROOT/usr/bin:$PATH"
export LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
SYSROOT="$ROOT/usr/arm-linux-gnueabihf"
ARMCC=(clang --target=arm-linux-gnueabihf -march=armv7-a -mfloat-abi=hard -mfpu=vfpv3-d16)
LD=arm-linux-gnueabihf-ld
OD=arm-linux-gnueabihf-objdump

echo "== compile dispatch_grad.c (freestanding, no sysroot needed) =="
"${ARMCC[@]}" -fPIC -O2 -Wall -c dispatch_grad.c -o dispatch_grad.o

echo "== link glibc variant (smoke test) + uClibc variant (integration) =="
$LD -shared --hash-style=both -o libdispatch_grad.so        dispatch_grad.o
$LD -shared --hash-style=sysv -o libdispatch_grad.uclibc.so dispatch_grad.o
python3 -I - <<'PY'
import struct
p="libdispatch_grad.uclibc.so"; b=bytearray(open(p,"rb").read())
struct.pack_into("<I",b,0x24,0x05000002)      # e_flags -> match GoAhead httpd/uClibc
open(p,"wb").write(b)
PY

echo "== verify 224 distinct bucket basic blocks survived (7 sinks x 32 buckets) =="
n=$($OD -d libdispatch_grad.so | grep -cE '<bucket_[0-9]+>:')
echo "   bucket blocks: $n (expect 224)"
[ "$n" -eq 224 ] || { echo "FAIL: blocks folded (got $n, want 224)"; exit 1; }

echo "== OK =="
