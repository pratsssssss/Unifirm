#!/usr/bin/env bash
# One-time, no-sudo fetch of the ARMv7-A cross toolchain + qemu-user for Layer 4.
# Downloads .debs and extracts them into a local prefix (default: ./toolchain).
# The fuzzing loop itself stays offline; this is setup only.
set -euo pipefail
ARM_PREFIX="${ARM_PREFIX:-$(cd "$(dirname "$0")" && pwd)/toolchain}"
DEBS="$ARM_PREFIX/debs"
mkdir -p "$DEBS" "$ARM_PREFIX/root"

PKGS="binutils-arm-linux-gnueabihf binutils-common libbinutils libctf0 libgprofng0 \
qemu-user libc6-armhf-cross libc6-dev-armhf-cross linux-libc-dev-armhf-cross libgcc-s1-armhf-cross"

echo "[fetch] downloading debs into $DEBS"
( cd "$DEBS" && for p in $PKGS; do apt-get download "$p" 2>/dev/null || echo "  (skip $p)"; done )
echo "[fetch] extracting into $ARM_PREFIX/root"
for d in "$DEBS"/*.deb; do dpkg-deb -x "$d" "$ARM_PREFIX/root"; done
echo "[fetch] done. Export:"
echo "  export ARM_PREFIX=$ARM_PREFIX"
