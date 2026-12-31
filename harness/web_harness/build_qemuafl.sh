#!/usr/bin/env bash
# Build afl-qemu-trace (qemuafl) so the campaign can run. qemuafl is a patched
# QEMU fork that AFL++ builds from source; it needs glib-2.0 + pixman dev headers
# and ninja/meson/python. On a box with sudo this is one apt-get; here we try the
# no-sudo apt-download+extract path and point the build at the local prefix.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${QEMUAFL_PREFIX:-$HERE/.deps}"
mkdir -p "$PREFIX/debs" "$PREFIX/root"

echo "[1/3] fetch build deps (no sudo)"
DEPS="libglib2.0-dev libglib2.0-0t64 libpixman-1-dev libpixman-1-0 \
libpcre2-dev zlib1g-dev ninja-build meson"
( cd "$PREFIX/debs" && for p in $DEPS; do apt-get download "$p" 2>/dev/null || echo "  (skip $p)"; done )
for d in "$PREFIX"/debs/*.deb; do dpkg-deb -x "$d" "$PREFIX/root" 2>/dev/null || true; done
export PKG_CONFIG_PATH="$PREFIX/root/usr/lib/x86_64-linux-gnu/pkgconfig:$PREFIX/root/usr/share/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$PREFIX/root"
export PATH="$PREFIX/root/usr/bin:$PATH"

echo "[2/3] get AFL++ source"
SRC="${AFLPP_SRC:-$PREFIX/AFLplusplus}"
[ -d "$SRC" ] || git clone --depth 1 https://github.com/AFLplusplus/AFLplusplus "$SRC"

echo "[3/3] build qemu_mode"
if ! pkg-config --exists glib-2.0; then
  echo "ERROR: glib-2.0 dev headers still not visible to pkg-config."
  echo "       qemuafl cannot build without them. On a box with sudo:"
  echo "         sudo apt-get install -y libglib2.0-dev libpixman-1-dev ninja-build meson"
  echo "       then re-run:  (cd $SRC && ./build.sh && cd qemu_mode && ./build_qemu_support.sh)"
  exit 2
fi
( cd "$SRC" && make && cd qemu_mode && ./build_qemu_support.sh )
echo "afl-qemu-trace built: $SRC/afl-qemu-trace"
echo "export AFL_QEMU_TRACE=$SRC/afl-qemu-trace   # then run run_dispatch.sh"
