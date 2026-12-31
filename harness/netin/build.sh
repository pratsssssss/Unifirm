#!/usr/bin/env bash
# harness/netin/build.sh <out dir> [le|be|both]: builds the network-input shim from one source for MIPS32 little and
# big endian (o32, soft-float, MIPS32R2, PIC, no libc at link time: it binds to the firmware's musl when loaded).
#   <out dir>/netin-mipsel.so   <out dir>/netin-mips.so   (+ .sha256 next to each)
# Compiler: mipsel-linux-gnu-gcc (Debian/Ubuntu gcc-mipsel-linux-gnu; -EB selects big endian) or $NETIN_CC.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh <out dir> [le|be|both]}; which=${2:-both}
cc=${NETIN_CC:-mipsel-linux-gnu-gcc}
command -v "$cc" > /dev/null || { echo "netin: compiler $cc not found" >&2; exit 2; }
mkdir -p "$out"
flags=(-mips32r2 -mabi=32 -msoft-float -fPIC -O2 -Wall -Wno-unused-function -ffreestanding -fno-stack-protector
       -fno-tree-loop-distribute-patterns -nostdlib -shared -Wl,--hash-style=sysv -Wl,-soname,netin.so -Wl,-z,defs
       -Wl,--unresolved-symbols=ignore-all)
build() {  # build <-EL|-EB> <file>
  "$cc" "$1" "${flags[@]}" -o "$out/$2" "$here/netin.c"
  sha256sum "$out/$2" | cut -d' ' -f1 > "$out/$2.sha256"
}
case "$which" in
  le) build -EL netin-mipsel.so ;;
  be) build -EB netin-mips.so ;;
  both) build -EL netin-mipsel.so; build -EB netin-mips.so ;;
  *) echo "netin: le, be or both" >&2; exit 2 ;;
esac
