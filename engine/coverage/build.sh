#!/bin/bash
# build.sh: build cov.so (QEMU TCG plugin) against the qemuafl plugin header. Run inside unifirm.
# cov.so goes to $1 (default: next to cov.c). The image builds it at /opt/cov/cov.so (Dockerfile).
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-$H/cov.so}"
gcc -O2 -shared -fPIC -I"${AFL_PATH:-/afl}/qemu_mode/qemuafl/include/qemu" -o "$O" "$H/cov.c" && echo "built $O"
