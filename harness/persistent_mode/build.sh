#!/usr/bin/env bash
# Build the persistent-mode pair inside corebox/unifirm:
#   persist/build/libpm.so    guest preload (ARM, uClibc), goes BEFORE server/libharness.so in LD_PRELOAD
#   persist/build/pm_hook.so  host hook (x86_64), AFL_QEMU_PERSISTENT_HOOK, loaded by afl-qemu-trace
# Location-relative (works mounted at /core, standalone, or at /work via run.sh's "persist" stage): uses
# server/env.sh for ROOTFS/AFL_PATH so it always builds against THIS run's own rootfs and AFL++ install.
set -e
# PM_HERE/PM_ROOT, not HERE/ROOT/S -- web_harness/env.sh (sourced below) defines its own HERE/ROOT in this same shell.
PM_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PM_ROOT="$(cd "$PM_HERE/.." && pwd)"
. "$PM_ROOT/web_harness/env.sh"
R="$ROOTFS"; B="${PM_BUILD:-$PM_HERE/build}"   # PM_BUILD: run.sh builds into the run folder (code is read-only)
mkdir -p "$B"
arm-linux-gnueabi-gcc -O2 -Wall -shared -fPIC -nostdlib -fno-builtin -marm -Wl,--hash-style=sysv \
  -o "$B/libpm.so" "$PM_HERE/pm.c" -L"$R/lib" -l:libc.so.0 -l:libdl.so.0 -Wl,-rpath-link,"$R/lib"
gcc -O2 -Wall -shared -fPIC -I"${AFL_PATH:-/afl}/qemu_mode/qemuafl" -o "$B/pm_hook.so" "$PM_HERE/pm_hook.c"
echo "built: $(ls "$B" | tr '\n' ' ')"
