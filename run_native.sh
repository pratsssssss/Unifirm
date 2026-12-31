#!/usr/bin/env bash
# run_native.sh <firmware.bin> [secs] [tags]: the pipeline WITHOUT Docker, after `sudo ./install_native.sh`.
# Same stages, tags and settings as ./run.sh (which runs them in the unifirm:1.0 container); output in Output/.
set -euo pipefail
[ -x /afl/afl-fuzz ] && [ -f /opt/cov/cov.so ] && [ -e /work/run.sh ] || { echo "not set up: sudo ./install_native.sh first" >&2; exit 2; }
[ $# -ge 1 ] && [ -f "$1" ] || { echo "usage: $0 <firmware.bin> [secs] [tags]" >&2; exit 1; }
FW=$(readlink -f "$1"); shift
export IN_IMAGE=1 PATH=/afl:$PATH PYTHONDONTWRITEBYTECODE=1 OUTPUT=${OUTPUT:-/work/Output}
mkdir -p "$OUTPUT"
exec /work/run.sh "$FW" "$@"
