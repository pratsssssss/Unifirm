#!/usr/bin/env bash
# install_native.sh: set up THIS machine to run the pipeline without Docker (the same steps as the Dockerfile).
#
#   sudo ./install_native.sh            (Ubuntu 24.04 x86_64; needs root and network once; ~15-25 min, builds qemu)
#   then:  ./run_native.sh <firmware.bin> [secs] [tags]      (as a normal user)
#
# What it does: installs the Ubuntu packages the Dockerfile installs, builds AFL++ v4.32c with qemu mode for ARM in
# /afl (+ /afl4m with a 4 MiB test-case limit, used for the NTFS images), the MIPS32 runners /afl-mipsel and
# /afl-mips (arch stage, harness/architecture/build-afl-qemu.sh), builds the real-coverage plugin in
# /opt/cov, and links /work -> this folder (run.sh runs its stages from /work, as inside the image).
# Docker is the recommended way (README.md, section "Quick start"); this is for machines without Docker.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
. /etc/os-release
[ "${ID:-}" = ubuntu ] || echo "warning: tested on Ubuntu 24.04 only (this is ${PRETTY_NAME:-unknown})" >&2
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  build-essential git ca-certificates python3 python3-pip python3-venv \
  qemu-user-static gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi gcc-mipsel-linux-gnu \
  squashfs-tools file curl wget time procps \
  meson ninja-build libglib2.0-dev libpixman-1-dev pkg-config flex bison \
  automake autoconf libtool python3-setuptools cpio xz-utils gdb-multiarch binwalk

if [ ! -x /afl/afl-fuzz ] || [ ! -x /afl/afl-qemu-trace ]; then
  rm -rf /afl /afl4m
  git clone --depth 1 -b v4.32c https://github.com/AFLplusplus/AFLplusplus /afl
  test "$(git -C /afl rev-parse HEAD)" = c340a022e2546488c15f85593d0f37e30eeaab3a
  ( cd /afl && make NO_NYX=1 afl-fuzz afl-showmap afl-tmin afl-analyze afl-cmin )
  ( cd /afl/qemu_mode && CPU_TARGET=arm NO_PYTHON=1 ./build_qemu_support.sh )
fi
if [ ! -x /afl4m/afl-fuzz ]; then
  rm -rf /afl4m; cp -a /afl /afl4m
  sed -i 's/^#define MAX_FILE (1 \* 1024 \* 1024L)$/#define MAX_FILE (4 * 1024 * 1024L)/' /afl4m/include/config.h
  ( cd /afl4m && rm -f afl-fuzz afl-showmap afl-tmin && make NO_NYX=1 afl-fuzz afl-showmap afl-tmin >/dev/null )
  cp -p /afl/afl-qemu-trace /afl4m/afl-qemu-trace
fi
# MIPS32 runners for the arch stage (same AFL++ commit, one tree per family, with manifest)
[ -x /afl-mipsel/afl-qemu-trace ] || { rm -rf /afl-mipsel; bash "$HERE/harness/architecture/build-afl-qemu.sh" mips32le /afl-mipsel; }
[ -x /afl-mips/afl-qemu-trace ] || { rm -rf /afl-mips; bash "$HERE/harness/architecture/build-afl-qemu.sh" mips32be /afl-mips; }
mkdir -p /opt/cov && bash "$HERE/engine/coverage/build.sh" /opt/cov/cov.so && chmod a+r /opt/cov/cov.so
if [ -e /work ] && [ "$(readlink -f /work)" != "$HERE" ]; then
  echo "/work exists and is not this folder: move it away, then rerun (run.sh needs /work = $HERE)" >&2; exit 1
fi
ln -sfn "$HERE" /work
chmod -R a+rX "$HERE"
echo "done: /afl, /afl4m, /afl-mipsel, /afl-mips, /opt/cov/cov.so, /work -> $HERE.  Run: ./run_native.sh <firmware.bin> [secs] [tags]"
