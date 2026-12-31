#!/bin/sh
# Build the triage runtime inside unifirm. Nothing here is used while fuzzing.
#   <build>/ctx.so    crash context: signal, pc, lr, sp, address, r0-r3, state (guest, ARM)
#   <build>/model.so  command log + realistic configuration model   (guest, ARM, linked against the image's libc)
#   <build>/pact.so   TCG plugin: shadow call stack, saved-LR watch, loop oracle, executed path (host)
#   sh triage/root_cause/build.sh [rootfs] [build dir]     (defaults: $ROOTFS or /core/rootfs, $RCT_BUILD or triage/root_cause/build)
set -e
S=$(cd "$(dirname "$0")" && pwd)
R=${1:-${ROOTFS:-/core/rootfs}}; B=${2:-${RCT_BUILD:-$S/build}}
mkdir -p $B
A="-O1 -shared -fPIC -nostdlib -fno-builtin -Wl,--hash-style=sysv -L$R/lib -l:libc.so.0 -l:libdl.so.0 -Wl,-rpath-link,$R/lib"
for m in ctx model guard; do arm-linux-gnueabi-gcc -Wall -Wno-unused-function -o $B/$m.so $S/$m.c $A; done
gcc -O2 -shared -fPIC -Wall -I/afl/qemu_mode/qemuafl/include/qemu -o $B/pact.so $S/pact.c
echo built: $(ls $B)
